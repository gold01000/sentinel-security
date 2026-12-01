"""Server-side account management for Sentinel (first admin, emergency reset).

Run as the service user so the data directory permissions stay intact:
    python3 scripts/manage_users.py create-admin admin --name "보안 관리자"
    python3 scripts/manage_users.py reset-password admin
    python3 scripts/manage_users.py unlock admin
    python3 scripts/manage_users.py list
Changes apply to a running server immediately; sessions of a reset user end on their next request.
"""
import argparse
import getpass
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from security_app import auth  # noqa: E402
from security_app.storage import LOCK, prepare  # noqa: E402


def ask_password(username):
    if not sys.stdin.isatty():
        raise SystemExit("터미널에서 실행하세요(비밀번호를 화면에 표시하지 않고 입력받습니다). 또는 --temp 로 임시 비밀번호를 발급하세요.")
    first = getpass.getpass("새 비밀번호: ")
    auth.check_password_policy(first, username)
    if getpass.getpass("비밀번호 확인: ") != first:
        raise SystemExit("비밀번호가 일치하지 않습니다.")
    return first


def main():
    parser = argparse.ArgumentParser(description="Sentinel 사용자 관리 (서버 전용)")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-admin", help="관리자 계정 생성")
    create.add_argument("username")
    create.add_argument("--name", default="")
    create.add_argument("--temp", action="store_true", help="임시 비밀번호를 발급하고 첫 로그인 때 변경하게 함")
    reset = sub.add_parser("reset-password", help="비밀번호 재설정(잠금 해제 포함)")
    reset.add_argument("username")
    reset.add_argument("--temp", action="store_true")
    unlock = sub.add_parser("unlock", help="로그인 잠금 해제")
    unlock.add_argument("username")
    sub.add_parser("list", help="사용자 목록")
    args = parser.parse_args()
    prepare()
    try:
        if args.command == "create-admin":
            username = auth.clean_username(args.username)
            password = None if args.temp else ask_password(username)
            user, password = auth.create_user(username, "admin", args.name, password, must_change=args.temp)
            auth.audit({"username": "(server-cli)", "role": "admin"}, "local", "user.create", user["username"], "admin")
            print(f"관리자 '{user['username']}' 생성 완료.")
            if args.temp:
                print(f"임시 비밀번호: {password}  (첫 로그인 때 변경해야 합니다)")
        elif args.command in ("reset-password", "unlock"):
            username = auth.clean_username(args.username)
            password = None
            if args.command == "reset-password" and not args.temp:
                password = ask_password(username)
            with LOCK:
                data = auth.load_users()
                user = auth.find(data, username=username)
                if not user:
                    raise SystemExit("사용자를 찾을 수 없습니다.")
                user.update(failed_count=0, locked_until=None)
                if args.command == "reset-password":
                    password = password or auth.temp_password()
                    # Sessions held by the running server are refused once they predate revoked_at.
                    user.update(password=auth.hash_password(password), must_change_password=bool(args.temp),
                                revoked_at=time.time())
                auth.save_users(data)
            auth.audit({"username": "(server-cli)", "role": "admin"}, "local",
                       "user.update", username, "reset_password=True" if args.command == "reset-password" else "unlock=True")
            print("완료.")
            if args.command == "reset-password" and args.temp:
                print(f"임시 비밀번호: {password}  (첫 로그인 때 변경해야 합니다)")
        else:
            for u in auth.load_users()["users"]:
                p = auth.public_user(u)
                state = "비활성" if p["disabled"] else "잠김" if p["locked"] else "정상"
                print(f"{p['username']:<20} {p['role_label']:<5} {state:<4} 마지막 로그인 {p['last_login'] or '-'}")
    except ValueError as e:
        raise SystemExit(str(e)) from None


if __name__ == "__main__":
    main()
