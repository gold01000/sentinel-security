"""Storage and API operations for the security advisory response workflow."""
import base64
import binascii
import csv
import io
import json
import re
import secrets
import shutil
import subprocess

from . import advisories as adv
from . import assets
from .storage import DATA, LOCK, atomic_json

ADV_DIR = DATA / "advisories"
MAX_UPLOAD = 20 * 1024 * 1024
MAX_TEXT = 2 * 1024 * 1024
PDF_TIMEOUT = 60
ID_RE = re.compile(r"[0-9a-f]{24}")
ACTION_STATUSES = {"todo": "조치 전", "in_progress": "조치 중", "done": "조치 완료", "exception": "예외(위험 수용)",
                   "verified": "재판정으로 확인"}


def path_for(identifier):
    if not isinstance(identifier, str) or not ID_RE.fullmatch(identifier):
        raise KeyError("권고문을 찾을 수 없습니다.")
    return ADV_DIR / (identifier + ".json")


def load(identifier):
    p = path_for(identifier)
    with LOCK:
        if not p.exists():
            raise KeyError("권고문을 찾을 수 없습니다.")
        return json.loads(p.read_text(encoding="utf-8"))


def save(record):
    ADV_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    record["updated_at"] = adv.now()
    with LOCK:
        atomic_json(path_for(record["id"]), record)
    return record


def pdf_available():
    return bool(shutil.which("pdftotext"))


def extract_text(raw, name):
    if raw[:5] == b"%PDF-":
        if not pdf_available():
            raise ValueError("PDF에서 글자를 추출하려면 poppler-utils(pdftotext)가 필요합니다. 권고문 본문을 복사해 붙여 넣어도 됩니다.")
        ADV_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = ADV_DIR / (".extract-" + secrets.token_hex(8) + ".pdf")
        try:
            with open(tmp, "xb") as f:
                tmp.chmod(0o600)
                f.write(raw)
            proc = subprocess.run(["pdftotext", "-layout", "-enc", "UTF-8", "-q", str(tmp), "-"], capture_output=True,
                                  timeout=PDF_TIMEOUT, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        except subprocess.TimeoutExpired as e:
            raise ValueError("PDF 글자 추출 시간이 초과되었습니다.") from e
        finally:
            tmp.unlink(missing_ok=True)
        text = proc.stdout.decode("utf-8", "replace")
        if not text.strip():
            raise ValueError("PDF에서 글자를 추출하지 못했습니다. 스캔 이미지 PDF는 지원하지 않습니다. 본문을 붙여 넣으세요.")
        return text[:MAX_TEXT]
    try:
        return raw.decode("utf-8-sig")[:MAX_TEXT]
    except UnicodeDecodeError as e:
        raise ValueError("PDF 또는 UTF-8 텍스트 파일만 지원합니다.") from e


def create(body, actor=None):
    name = str(body.get("name") or "붙여 넣은 권고문")[:200]
    if body.get("data"):
        try:
            raw = base64.b64decode(body["data"], validate=True)
        except (binascii.Error, ValueError, TypeError) as e:
            raise ValueError("올바르지 않은 파일 데이터입니다.") from e
        if len(raw) > MAX_UPLOAD:
            raise ValueError("권고문 파일은 최대 20 MB입니다.")
        text = extract_text(raw, name)
    elif isinstance(body.get("text"), str) and body["text"].strip():
        text = body["text"][:MAX_TEXT]
    else:
        raise ValueError("권고문 PDF를 선택하거나 본문을 붙여 넣으세요.")
    if "\x00" in text or len(re.sub(r"\s", "", text)) < 20:
        raise ValueError("권고문 내용을 찾을 수 없습니다. PDF 또는 UTF-8 텍스트를 확인하세요.")
    record = adv.parse_advisory(text, name)
    record.update(id=secrets.token_hex(12), created_at=adv.now(), created_by=actor, confirmed=False, statuses={},
                  assessment=None)
    return save(record)


def summary_row(record):
    a = record.get("assessment") or {}
    return {"id": record["id"], "title": record["title"], "date": record.get("date", ""), "cves": len(record.get("cves", [])),
            "confirmed": record.get("confirmed", False), "created_at": record.get("created_at"),
            "warnings": sum(1 for w in record.get("warnings", []) if w["level"] == "warning"),
            "summary": adv.summarize(a.get("results", []), record.get("statuses", {})) if a else None,
            "assessed_at": a.get("assessed_at")}


def list_all():
    if not ADV_DIR.exists():
        return []
    rows = []
    for p in ADV_DIR.glob("*.json"):
        try:
            rows.append(summary_row(json.loads(p.read_text(encoding="utf-8"))))
        except (ValueError, KeyError, OSError):
            continue
    return sorted(rows, key=lambda r: (r["date"] or "", r["created_at"] or ""), reverse=True)


def clean_products(products):
    if not isinstance(products, list) or len(products) > 100:
        raise ValueError("제품은 최대 100개입니다.")
    out = []
    for p in products:
        if not isinstance(p, dict):
            raise ValueError("제품 형식이 올바르지 않습니다.")
        key = str(p.get("key", "")).strip()
        if key and not re.fullmatch(r"[\w.-]{1,60}", key):
            raise ValueError("제품 키 형식이 올바르지 않습니다.")
        cves = p.get("cves", [])
        if not isinstance(cves, list) or not all(isinstance(c, str) and adv.CVE_RE.fullmatch(c) for c in cves):
            raise ValueError("CVE 형식이 올바르지 않습니다. 예: CVE-2026-12345")
        rows = p.get("rows", [])
        if not isinstance(rows, list) or len(rows) > 100:
            raise ValueError("버전 행은 제품당 최대 100개입니다.")
        clean_rows = []
        for r in rows:
            if not isinstance(r, dict):
                raise ValueError("버전 행 형식이 올바르지 않습니다.")
            row = {k: str(r.get(k, "")).strip()[:200] for k in ("label", "affected", "fixed")}
            if any(ord(ch) < 32 for v in row.values() for ch in v):
                raise ValueError("제어 문자는 입력할 수 없습니다.")
            if row["affected"] and not adv.VER_EXPR_RE.search(row["affected"]):
                raise ValueError(f"영향 버전 '{row['affected']}'을(를) 해석할 수 없습니다. 예: 16.16 미만, 19.2.0 이상, 19.2.8 미만")
            clean_rows.append(row)
        out.append({"key": key, "label": str(p.get("label", "")).strip()[:120], "cves": list(dict.fromkeys(cves)),
                    "rows": clean_rows})
    return out


def update(identifier, body):
    record = load(identifier)
    if "title" in body:
        record["title"] = str(body["title"]).strip()[:300]
    if "date" in body:
        if body["date"] and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(body["date"])):
            raise ValueError("날짜는 YYYY-MM-DD 형식입니다.")
        record["date"] = str(body["date"])
    if "products" in body:
        record["products"] = clean_products(body["products"])
        record["assessment"] = None
    if "actions" in body:
        acts = body["actions"]
        if not isinstance(acts, list) or len(acts) != len(record.get("actions", [])):
            raise ValueError("조치사항 형식이 올바르지 않습니다.")
        for item, done in zip(record["actions"], acts):
            item["done"] = bool(done)
    if "confirmed" in body:
        record["confirmed"] = bool(body["confirmed"])
        if record["confirmed"] and not judgeable(record):
            raise ValueError(NO_PRODUCTS)
    record["warnings"] = adv.check_consistency(record)
    return save(record)


NO_PRODUCTS = ("판정할 제품이 없습니다. 추출 결과에 제품과 영향 버전을 추가하거나, 제품을 지정한 뒤 확인하세요. "
               "제품이 없으면 판정 결과가 '해당 0건'으로 나와 영향이 없는 것처럼 보입니다.")


def judgeable(record):
    """True when at least one product names a known product key."""
    return any(p.get("key") for p in record.get("products") or [])


def assess(identifier, collect=True):
    record = load(identifier)
    if not record.get("confirmed"):
        raise ValueError("추출 결과를 확인하고 [확인 완료]를 저장한 뒤 판정하세요.")
    if not judgeable(record):
        raise ValueError(NO_PRODUCTS)
    inventory = assets.collect() if collect else assets.load()
    results = adv.assess(record, inventory["assets"])
    previous = {adv.result_key(r): r["status"] for r in ((record.get("assessment") or {}).get("results") or [])}
    statuses = record.setdefault("statuses", {})
    for r in results:
        key = adv.result_key(r)
        if r["status"] in ("patched", "not_affected") and previous.get(key) in ("affected", "review"):
            statuses[key] = {"status": "verified", "note": f"재판정에서 {r['version']} 확인 ({r['reason']})",
                             "updated_at": adv.now()}
    record["assessment"] = {"assessed_at": adv.now(), "results": results, "asset_count": len(inventory["assets"]),
                            "collect_notes": inventory.get("collect_notes", []),
                            "summary": adv.summarize(results, statuses)}
    return save(record)


def set_status(identifier, body, actor=None):
    record = load(identifier)
    key, status = str(body.get("key", "")), str(body.get("status", ""))
    if status not in ACTION_STATUSES or status == "verified":
        raise ValueError("조치 상태가 올바르지 않습니다.")
    results = (record.get("assessment") or {}).get("results") or []
    if key not in {adv.result_key(r) for r in results}:
        raise ValueError("판정 결과에 없는 항목입니다.")
    note = str(body.get("note", "")).strip()[:1000]
    if status == "exception" and not note:
        raise ValueError("예외 처리에는 사유를 입력하세요.")
    record.setdefault("statuses", {})[key] = {"status": status, "note": note, "updated_at": adv.now(), "by": actor}
    record["assessment"]["summary"] = adv.summarize(results, record["statuses"])
    return save(record)


def delete(identifier):
    p = path_for(identifier)
    with LOCK:
        if not p.exists():
            raise KeyError("권고문을 찾을 수 없습니다.")
        p.unlink()
    return {"deleted": identifier}


def report_csv(identifier):
    record = load(identifier)
    results = (record.get("assessment") or {}).get("results") or []
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["권고문", "권고일", "CVE", "제품", "자산", "위치", "현재 버전", "판정", "근거", "목표 버전",
                "조치 상태", "메모", "변경자", "상태 변경 시각", "판정 시각"])
    for r in results:
        st = record.get("statuses", {}).get(adv.result_key(r), {})
        default = "-" if r["status"] in ("patched", "not_affected") else "조치 전"
        w.writerow([record["title"], record.get("date", ""), " ".join(r["cves"]), r["product_label"], r["asset"],
                    r["location"], r["version"], adv.STATUS_LABELS[r["status"]], r["reason"], r["target"],
                    ACTION_STATUSES.get(st.get("status"), default), st.get("note", ""), st.get("by") or "", st.get("updated_at", ""),
                    record["assessment"]["assessed_at"]])
    if not results:
        w.writerow([record["title"], record.get("date", ""), " ".join(record.get("cves", [])), "", "", "", "",
                    "판정 전", "", "", "", "", "", "", ""])
    return ("﻿" + out.getvalue()).encode("utf-8")
