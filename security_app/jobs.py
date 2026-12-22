import concurrent.futures
import copy
import datetime
import json
import pathlib
import secrets
import threading

from .catalog import CATALOG, BOLA, BOPLA, PRIVACY, TRIAGE
from .network import validate_url, scoped_url
from .storage import (DATA, atomic_json, cleanup_uploads, load_settings, remove_upload, resolve_source,
                      upload_folder_of)
from .scanning import Scan, Cancelled, redact_tree
from . import code_overview, exclusions, finding_review, llm

ACTIVE = ("queued", "running", "analyzing")


def sweep_days(settings):
    """Age in days after which old uploads are swept; None when automatic deletion is off."""
    days = settings.get("upload_retention_days", 7)
    return None if not isinstance(days, int) or days < 0 else max(days, 1)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def clean_options(body, settings):
    if not isinstance(body, dict):
        raise ValueError("JSON 객체가 필요합니다.")
    kind = body.get("kind")
    if kind not in ("source", "web", "privacy", "ai"):
        raise ValueError("점검 종류가 올바르지 않습니다.")
    privacy_target = body.get("privacy_target", "source")
    if privacy_target not in ("source", "site", "both"):
        raise ValueError("개인정보 점검 대상이 올바르지 않습니다.")
    allowed = {s["id"] for s in CATALOG if kind in s["kinds"]}
    if kind == "privacy" and privacy_target in ("site", "both"):
        allowed |= {BOLA, BOPLA}
    requested = body.get("skills", sorted(allowed))
    if not isinstance(requested, list) or not requested or not all(isinstance(x, str) and x in allowed for x in requested):
        raise ValueError("해당 탭의 점검 항목을 한 개 이상 선택하세요.")
    options = {"kind": kind, "privacy_target": privacy_target, "skills": list(dict.fromkeys(requested)),
               "target_name": str(body.get("target_name", settings["target_name"]))[:120]}
    for name in ("active_scan", "authorized", "git_history", "use_llm"):
        if name in body and not isinstance(body[name], bool):
            raise ValueError(name + " 값은 참/거짓이어야 합니다.")
        options[name] = body.get(name, False)
    needs_source = kind in ("source", "ai") or kind == "privacy" and privacy_target in ("source", "both")
    needs_site = kind == "web" or kind == "privacy" and privacy_target in ("site", "both")
    if needs_site and not options["authorized"]:
        raise ValueError("관리하거나 점검 권한이 있는 사이트인지 확인하세요.")
    if needs_source:
        options["source_path"] = str(resolve_source(body.get("source_path", settings.get("source_path"))))
        options["exclude"] = exclusions.clean(body.get("exclude"))
    if needs_site:
        options["site_url"] = validate_url(body.get("site_url", settings.get("site_url", "")))
        for name in ("endpoints", "object_paths", "admin_paths", "page_paths"):
            values = body.get(name, [])
            limit = 50 if name == "page_paths" else 30
            if not isinstance(values, list) or len(values) > limit:
                raise ValueError("경로는 항목별 허용 개수를 초과할 수 없습니다.")
            for value in values:
                scoped_url(options["site_url"], value)
            options[name] = list(dict.fromkeys(values))
        fields = body.get("expected_fields", [])
        if not isinstance(fields, list) or len(fields) > 200 or not all(isinstance(x, str) and len(x) <= 160 for x in fields):
            raise ValueError("허용 필드 목록은 최대 200개입니다.")
        options["expected_fields"] = fields
        auth_mode = body.get("auth_mode")
        if auth_mode is None:
            auth_mode = "bearer" if body.get("token_a") or body.get("token_b") else "none"
        if auth_mode not in ("none", "bearer", "form", "json"):
            raise ValueError("사이트 인증 방식이 올바르지 않습니다.")
        options["auth_mode"] = auth_mode
        for name in ("token_a", "token_b"):
            value = body.get(name, "")
            if not isinstance(value, str) or len(value) > 8192 or any(ord(c) < 32 for c in value):
                raise ValueError("인증 토큰 형식이 올바르지 않습니다.")
            options[name] = value
        for name in ("username_a", "password_a", "username_b", "password_b"):
            value = body.get(name, "")
            if not isinstance(value, str) or len(value) > 8192 or any(ord(c) < 32 for c in value):
                raise ValueError("로그인 정보 형식이 올바르지 않습니다.")
            options[name] = value
        if auth_mode in ("form", "json"):
            for name, default in (("login_path", "/login"), ("verify_path", "/")):
                value = body.get(name, default)
                scoped_url(options["site_url"], value)
                options[name] = value
            for name, default in (("username_field", "username"), ("password_field", "password"),
                                  ("csrf_field", ""), ("token_field", ""), ("success_text", "")):
                value = body.get(name, default)
                if not isinstance(value, str) or len(value) > 200 or any(ord(c) < 32 for c in value):
                    raise ValueError("로그인 필드 설정이 올바르지 않습니다.")
                options[name] = value
            if not options["username_field"] or not options["password_field"]:
                raise ValueError("아이디·비밀번호 필드 이름을 입력하세요.")
            if not options["username_a"] or not options["password_a"]:
                raise ValueError("사용자 A의 아이디와 비밀번호를 입력하세요.")
            if bool(options["username_b"]) != bool(options["password_b"]):
                raise ValueError("사용자 B의 아이디와 비밀번호를 모두 입력하세요.")
    if options["use_llm"] and (not settings.get("llm_enabled") or not settings.get("model")):
        raise ValueError("설정에서 LLM 분석을 활성화하고 모델을 선택하세요.")
    return options


class Manager:
    def __init__(self):
        self.lock = threading.RLock()
        self.jobs = {}
        self.events = {}
        self.sources = {}
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="security-scan")
        for path in sorted((DATA / "reports").glob("*.json"))[-100:]:
            try:
                job = json.loads(path.read_text())
                if job["status"] in ("running", "queued", "analyzing"):
                    job["status"] = "interrupted"
                    job["message"] = "서버 재시작으로 작업이 중단되었습니다. 다시 점검하세요."
                self.jobs[job["id"]] = job
            except (ValueError, KeyError, OSError):
                continue
        try:
            cleanup_uploads(sweep_days(load_settings()))
        except (OSError, ValueError):
            pass

    def update(self, identifier, patch):
        with self.lock:
            self.jobs[identifier].update(copy.deepcopy(patch))
            atomic_json(DATA / "reports" / (identifier + ".json"), self.jobs[identifier])

    def create(self, body, settings, actor=None):
        options = clean_options(body, settings)
        with self.lock:
            active = sum(j["status"] in ("queued", "running", "analyzing") for j in self.jobs.values())
            if active >= 4:
                raise ValueError("대기·실행 중인 작업이 4개입니다. 기존 작업 완료 후 다시 실행하세요.")
            identifier = secrets.token_hex(12)
            combined = options["kind"] == "privacy" and options["privacy_target"] == "both"
            display_target = ("업로드 소스 + " + options["site_url"]) if combined else options.get("source_path", options.get("site_url"))
            job = {"id": identifier, "kind": options["kind"], "status": "queued", "created_at": now(), "finished_at": None,
                   "created_by": actor,
                   "target_name": options["target_name"], "target": display_target,
                   "privacy_target": options["privacy_target"] if options["kind"] == "privacy" else None,
                   "skills": options["skills"], "active_scan": options["active_scan"], "exclude": options.get("exclude", []), "checks": [], "findings": [], "warnings": [],
                   "stats": {}, "message": "점검을 준비하고 있습니다.", "llm": {"status": "pending" if options["use_llm"] else "disabled"}}
            known = [settings.get("api_key", ""), options.get("token_a", ""), options.get("token_b", ""),
                     options.get("username_a", ""), options.get("password_a", ""),
                     options.get("username_b", ""), options.get("password_b", "")]
            self.jobs[identifier] = redact_tree(job, known)
            self.events[identifier] = threading.Event()
            self.sources[identifier] = options.get("source_path")
            self.update(identifier, {})
            self.executor.submit(self.run, identifier, options, dict(settings))
            return self.get(identifier)

    def run(self, identifier, options, settings):
        event = self.events[identifier]
        scan = Scan(self.jobs[identifier], options, settings, lambda p: self.update(identifier, p), event)
        try:
            self.update(identifier, {"status": "running"})
            scan.run()
            if options["use_llm"] and options["kind"] == "source":
                self.review(identifier, scan, options, settings)
            if options["use_llm"] and options.get("source_path"):
                try:
                    overview = code_overview.build(options["source_path"], scan.checkpoint,
                                                   exclude=exclusions.Matcher(options.get("exclude") or []))
                except Cancelled:
                    raise
                except Exception as e:  # noqa: BLE001 - the summary is optional context
                    overview = {"error": redact_tree(str(e), scan.secrets)[:300]}
                self.update(identifier, {"overview": redact_tree(overview, scan.secrets)})
            if options["use_llm"]:
                scan.checkpoint()
                self.update(identifier, {"status": "analyzing", "message": "마스킹한 결과를 LLM이 검토하고 있습니다."})
                try:
                    result = llm.analyze(settings, self.get(identifier), scan.secrets)
                    scan.checkpoint()
                    self.update(identifier, {"llm": result})
                except Cancelled:
                    raise
                except Exception as e:
                    self.update(identifier, {"llm": {"status": "failed", "text": redact_tree(str(e), scan.secrets)[:500]}})
            incomplete = any(c["status"] not in ("completed", "not_applicable") for c in scan.checks) or scan.stats["findings_limited"]
            self.update(identifier, {"status": "partial" if incomplete else "completed", "finished_at": now(),
                                     "message": "점검 완료 · 미검사·실패 항목을 확인하세요." if incomplete else "설정된 범위의 점검을 완료했습니다."})
        except Cancelled:
            self.update(identifier, {"status": "cancelled", "finished_at": now(), "message": "사용자가 점검을 중지했습니다.",
                                     "llm": {"status": "cancelled"} if options["use_llm"] else {"status": "disabled"}})
        except Exception as e:
            self.update(identifier, {"status": "failed", "finished_at": now(), "message": redact_tree(str(e), scan.secrets)[:500]})
        finally:
            with self.lock:
                self.events.pop(identifier, None)
                self.sources.pop(identifier, None)
            self.cleanup(identifier, options, settings)

    def review(self, identifier, scan, options, settings):
        """Per-finding LLM verdicts, plus coverage of findings left without one."""
        if not finding_review.candidates(scan.findings):
            self.update(identifier, {"review": {"status": "not_applicable", "eligible": 0, "reviewed": 0, "counts": {},
                                                "coverage": finding_review.coverage(scan.findings)}})
            return
        scan.checkpoint()
        self.update(identifier, {"status": "analyzing", "review": {"status": "running"},
                                 "message": "LLM이 코드 발견 항목을 주변 코드와 함께 판정하고 있습니다."})
        try:
            summary = finding_review.review(
                settings, scan.findings, options["source_path"], scan.secrets,
                complete=lambda system, user, finding=None: llm.complete(
                    settings, system, user,
                    trace={"job": identifier, "stage": "finding_review", "finding": finding, "secrets": scan.secrets}),
                checkpoint=scan.checkpoint,
                progress=lambda i, n: self.update(identifier, {
                    "message": f"LLM이 코드 발견 항목을 판정하고 있습니다 ({i}/{n})."}))
        except Cancelled:
            raise
        except Exception as e:
            summary = {"status": "failed", "error": redact_tree(str(e), scan.secrets)[:300],
                       "coverage": finding_review.coverage(scan.findings)}
        self.update(identifier, {"findings": scan.findings, "review": summary})

    def cleanup(self, identifier, options, settings):
        """Remove uploaded source per the retention setting (안내서: 점검 후 잔존 정보 제거)."""
        try:
            with self.lock:
                busy = {upload_folder_of(s) for s in self.sources.values() if s}
            folder = upload_folder_of(options.get("source_path")) if options.get("source_path") else None
            if settings.get("upload_retention_days") == 0 and folder and folder not in busy and remove_upload(folder):
                self.update(identifier, {"source_deleted_at": now()})
            days = sweep_days(settings)
            if days is not None:
                cleanup_uploads(days, keep=busy)
        except OSError:
            pass

    def get(self, identifier):
        with self.lock:
            if identifier not in self.jobs:
                raise KeyError("점검 작업을 찾을 수 없습니다.")
            return copy.deepcopy(self.jobs[identifier])

    def list(self):
        with self.lock:
            ordered = sorted(self.jobs.values(), key=lambda j: j["created_at"], reverse=True)[:100]
            return [{k: copy.deepcopy(v) for k, v in j.items() if k not in ("findings", "checks", "llm")} |
                    {"finding_count": len(j["findings"])} for j in ordered]

    def cancel(self, identifier):
        with self.lock:
            if identifier not in self.jobs:
                raise KeyError("점검 작업을 찾을 수 없습니다.")
            if identifier not in self.events:
                raise ValueError("이미 종료된 작업입니다.")
            self.events[identifier].set()
            return {"message": "중지를 요청했습니다. 실행 중인 HTTP 요청은 응답·시간 제한 후 중지됩니다."}

    def shutdown(self):
        with self.lock:
            for event in self.events.values():
                event.set()
        self.executor.shutdown(wait=True, cancel_futures=True)
