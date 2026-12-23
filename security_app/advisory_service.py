"""Storage and API operations for the security advisory response workflow."""
import base64
import binascii
import csv
import hashlib
import io
import json
import re
import secrets
import shutil
import subprocess

from . import advisories as adv
from . import assets
from . import hwpx
from .storage import DATA, LOCK, atomic_json

ADV_DIR = DATA / "advisories"
MERGED_DIR = DATA / "advisories-merged"  # records removed by a merge, kept for recovery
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
    if hwpx.is_hwpx(raw):
        text = hwpx.extract(raw)
        if not text.strip():
            raise ValueError("HWPX에서 글자를 찾지 못했습니다.")
        return text[:MAX_TEXT]
    if raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError("HWP(이전 한글 형식)는 지원하지 않습니다. 한글에서 '다른 이름으로 저장 → HWPX'로 저장한 뒤 올리세요.")
    try:
        return raw.decode("utf-8-sig")[:MAX_TEXT]
    except UnicodeDecodeError as e:
        raise ValueError("PDF, HWPX 또는 UTF-8 텍스트 파일만 지원합니다.") from e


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
    mark = fingerprint(record.get("text", text))
    existing = next((r for r in all_records() if fingerprint_of(r) == mark), None)
    if existing:
        return {**existing, "duplicate": True}
    record.update(id=secrets.token_hex(12), created_at=adv.now(), created_by=actor, confirmed=False, statuses={},
                  assessment=None, fingerprint=mark)
    return save(record)


def fingerprint(text):
    """Identity of an advisory's content: whitespace-insensitive hash of the watermark-free text."""
    return hashlib.sha256(re.sub(r"\s+", " ", str(text or "")).strip().encode("utf-8")).hexdigest()


def fingerprint_of(record):
    return record.get("fingerprint") or fingerprint(record.get("text", ""))


def all_records():
    if not ADV_DIR.exists():
        return []
    out = []
    for p in ADV_DIR.glob("*.json"):
        try:
            out.append(json.loads(p.read_text(encoding="utf-8")))
        except (ValueError, OSError):
            continue
    return out


def related(record, records=None):
    """Other advisories with the same text (duplicates) or the same date and CVE set (possibly a revision)."""
    records = all_records() if records is None else records
    mark, cves = fingerprint_of(record), set(record.get("cves") or [])
    dup, similar = [], []
    for r in records:
        if r["id"] == record["id"]:
            continue
        ref = {"id": r["id"], "title": r.get("title", ""), "created_at": r.get("created_at")}
        if fingerprint_of(r) == mark:
            dup.append(ref)
        elif cves and set(r.get("cves") or []) == cves and (r.get("date") or "") == (record.get("date") or ""):
            similar.append(ref)
    return {"duplicates": dup, "similar": similar}


def detail(identifier):
    record = load(identifier)
    return {**record, **related(record)}


def summary_row(record):
    a = record.get("assessment") or {}
    return {"id": record["id"], "title": record["title"], "date": record.get("date", ""), "cves": len(record.get("cves", [])),
            "confirmed": record.get("confirmed", False), "created_at": record.get("created_at"),
            "warnings": sum(1 for w in record.get("warnings", []) if w["level"] == "warning"),
            "summary": adv.summarize(a.get("results", []), record.get("statuses", {})) if a else None,
            "assessed_at": a.get("assessed_at")}


def list_all():
    records = all_records()
    counts = {}
    for r in records:
        counts[fingerprint_of(r)] = counts.get(fingerprint_of(r), 0) + 1
    rows = []
    for r in records:
        try:
            rows.append({**summary_row(r), "duplicates": counts[fingerprint_of(r)] - 1})
        except KeyError:
            continue
    return sorted(rows, key=lambda r: (r["date"] or "", r["created_at"] or ""), reverse=True)


def manual_statuses(record):
    """Action records a person actually entered: not automatic verifications, not an untouched 'todo'."""
    return sum(1 for v in (record.get("statuses") or {}).values()
               if v.get("status") not in ("verified", "todo") or (v.get("note") or "").strip())


def products_mark(record):
    return hashlib.sha256(json.dumps(record.get("products") or [], sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def duplicate_groups():
    """Groups of advisories registered more than once, with the facts needed to pick the one to keep.

    The suggested record has the most manual action records, then is confirmed, then belongs to the extraction
    shared by the most copies, then was assessed most recently.
    Extractions are labelled A, B, ... so a reviewer can see when copies were edited differently.
    """
    groups = {}
    for r in all_records():
        groups.setdefault(fingerprint_of(r), []).append(r)
    out = []
    for members in groups.values():
        if len(members) < 2:
            continue
        variants = {}
        rows = []
        for r in sorted(members, key=lambda x: x.get("created_at") or ""):
            variant = variants.setdefault(products_mark(r), chr(65 + len(variants)))
            a = r.get("assessment") or {}
            rows.append({"id": r["id"], "title": r.get("title", ""), "created_at": r.get("created_at"),
                         "created_by": r.get("created_by") or "", "confirmed": bool(r.get("confirmed")),
                         "assessed_at": a.get("assessed_at"), "products": len(r.get("products") or []),
                         "rows": sum(len(p.get("rows") or []) for p in r.get("products") or []),
                         "variant": variant, "statuses": manual_statuses(r),
                         "actions_done": sum(1 for x in r.get("actions") or [] if x.get("done"))})
        share = {v: sum(1 for x in rows if x["variant"] == v) for v in variants.values()}
        # Copies extracted the same way by several uploads are likelier to be right than a lone variant.
        best = max(rows, key=lambda x: (x["statuses"], x["confirmed"], share[x["variant"]], x["assessed_at"] or ""))
        out.append({"title": rows[0]["title"], "date": members[0].get("date", ""), "members": rows,
                    "keep": best["id"], "variants": len(variants)})
    return sorted(out, key=lambda g: g["date"] or "", reverse=True)


def merge(keep_id, remove_ids, actor=None):
    """Fold duplicate advisories into ``keep_id`` and remove them.

    Action statuses move to the kept record (the most recent wins for the same item), checked advisory
    action items stay checked, and removed records are copied to ``advisories-merged`` before deletion.
    """
    keep = load(keep_id)
    if not isinstance(remove_ids, list) or not remove_ids or keep_id in remove_ids:
        raise ValueError("병합할 권고문을 선택하세요.")
    mark = fingerprint_of(keep)
    others = [load(i) for i in dict.fromkeys(remove_ids)]
    if any(fingerprint_of(r) != mark for r in others):
        raise ValueError("원문이 같은 권고문끼리만 병합할 수 있습니다.")
    statuses = keep.setdefault("statuses", {})
    for r in others:
        for key, st in (r.get("statuses") or {}).items():
            mine = statuses.get(key)
            if not mine or (st.get("updated_at") or "") > (mine.get("updated_at") or ""):
                statuses[key] = st
        done = {x.get("text") for x in r.get("actions") or [] if x.get("done")}
        for item in keep.get("actions") or []:
            item["done"] = bool(item.get("done") or item.get("text") in done)
    keep["fingerprint"] = mark
    keep.setdefault("merged", []).extend({"id": r["id"], "created_at": r.get("created_at"), "merged_at": adv.now(),
                                          "by": actor} for r in others)
    if keep.get("assessment"):
        keep["assessment"]["summary"] = adv.summarize(keep["assessment"].get("results") or [], statuses)
    save(keep)
    MERGED_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    for r in others:
        with LOCK:
            atomic_json(MERGED_DIR / (r["id"] + ".json"), {**r, "merged_into": keep_id, "merged_at": adv.now()})
        delete(r["id"])
    return keep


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
        search = str(p.get("search", "") or "").strip()[:200]
        if any(ord(ch) < 32 for ch in search):
            raise ValueError("제어 문자는 입력할 수 없습니다.")
        item = {"key": key, "label": str(p.get("label", "")).strip()[:120], "cves": list(dict.fromkeys(cves)),
                "rows": clean_rows}
        if not key:
            item["search"] = search
        out.append(item)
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
    """True when at least one product names a known product key or can be searched for by name."""
    return any(p.get("key") or adv.search_terms(p) for p in record.get("products") or [])


def assess(identifier, collect=True):
    record = load(identifier)
    if not record.get("confirmed"):
        raise ValueError("추출 결과를 확인하고 [확인 완료]를 저장한 뒤 판정하세요.")
    if not judgeable(record):
        raise ValueError(NO_PRODUCTS)
    inventory = assets.collect() if collect else assets.load()
    results = adv.assess(record, inventory["assets"], assets.load_packages())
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


def host_of(result, hosts_by_asset):
    """Which imported system an assessment result belongs to, or None for this server, manual and review-only rows."""
    host = hosts_by_asset.get(result.get("asset_id"))
    if host:
        return host
    if result.get("source") == "import" or str(result.get("asset_id", "")).startswith("import-"):
        return str(result.get("location", "")).split(" · ")[0].strip() or None
    return None


def cell_state(items, assessed_at, imported_at):
    """Summarize one advisory × system cell. States, worst first:
    stale (imported after the last assessment), open, done, safe, none (no matching product)."""
    counts = {"affected": 0, "review": 0, "patched": 0, "not_affected": 0, "open": 0, "in_progress": 0, "done": 0}
    for it in items:
        counts[it["status"]] += 1
        if it["status"] in ("affected", "review"):
            action = it["action"]
            if action in ("done", "exception"):
                counts["done"] += 1
            else:
                counts["open"] += 1
                counts["in_progress"] += action == "in_progress"
    if imported_at and assessed_at and imported_at > assessed_at:
        state = "stale"
    elif counts["open"]:
        state = "open"
    elif counts["done"]:
        state = "done"
    elif items:
        state = "safe"
    else:
        state = "none"
    return {"state": state, **counts}


def posture():
    """Action status of every advisory on every imported system (the asset security view)."""
    inventory = assets.load()
    imports = inventory.get("imports") or []
    hosts_by_asset = {a["id"]: (a.get("detail") or {}).get("host") for a in inventory.get("assets", [])
                      if a.get("source") == "import"}
    asset_counts = {}
    for host in hosts_by_asset.values():
        asset_counts[host] = asset_counts.get(host, 0) + 1
    systems = [{"host": x["host"], "os": x.get("os", ""), "manager": x.get("manager", ""),
                "imported_at": x.get("imported_at"), "packages": x.get("packages", 0),
                "assets": asset_counts.get(x["host"], 0)} for x in imports]
    imported_at = {s["host"]: s["imported_at"] for s in systems}
    advisories, cells = [], {}
    records = []
    if ADV_DIR.exists():
        for p in ADV_DIR.glob("*.json"):
            try:
                records.append(json.loads(p.read_text(encoding="utf-8")))
            except (ValueError, OSError):
                continue
    records.sort(key=lambda r: (r.get("date") or "", r.get("created_at") or ""), reverse=True)
    for record in records:
        a = record.get("assessment") or {}
        assessed = a.get("assessed_at")
        statuses = record.get("statuses") or {}
        grouped, common = {}, []
        for r in a.get("results") or []:
            key = adv.result_key(r)
            st = statuses.get(key) or {}
            item = {"key": key, "product_label": r.get("product_label", ""), "location": r.get("location", ""),
                    "version": r.get("version", ""), "target": r.get("target", ""), "status": r["status"],
                    "reason": r.get("reason", ""), "action": st.get("status", ""), "note": st.get("note", ""),
                    "updated_at": st.get("updated_at", ""), "by": st.get("by") or ""}
            host = host_of(r, hosts_by_asset)
            if host:
                grouped.setdefault(host, []).append(item)
            elif r.get("asset_id", "").startswith(("review-only-", "name-")):
                common.append(item)
        row = {"id": record["id"], "title": record.get("title", ""), "date": record.get("date", ""),
               "cves": len(record.get("cves", [])), "confirmed": bool(record.get("confirmed")),
               "assessed_at": assessed, "common": common,
               "products": [p.get("label") or adv.KNOWN_PRODUCTS.get(p.get("key"), (p.get("key") or "",))[0]
                            for p in record.get("products") or [] if p.get("key") or adv.search_terms(p)][:8]}
        advisories.append(row)
        if not assessed:
            continue
        cells[record["id"]] = {s["host"]: {**cell_state(grouped.get(s["host"], []), assessed, imported_at[s["host"]]),
                                           "items": grouped.get(s["host"], [])} for s in systems}
    return {"systems": systems, "advisories": advisories, "cells": cells,
            "action_labels": ACTION_STATUSES, "result_labels": adv.STATUS_LABELS}


# Questions to the LLM about one advisory or about the asset posture view. The server builds the context
# from stored data, so the browser cannot put arbitrary "results" in front of the model.
RESULT_ORDER = {"affected": 0, "review": 1, "patched": 2, "not_affected": 3}
CELL_LABELS = {"stale": "재판정 필요(판정 뒤 목록 갱신)", "open": "미조치", "done": "조치 완료·예외",
               "safe": "해당 없음·패치됨", "none": "해당 제품 없음"}
CHAT_RESULTS = 150
CHAT_TEXT = 8000


def action_label(result, status):
    default = "-" if result["status"] in ("patched", "not_affected") else "조치 전"
    return ACTION_STATUSES.get((status or {}).get("status"), default)


def chat_context(identifier):
    """What the model sees when asked about one advisory: extraction, judgements and action status."""
    record = load(identifier)
    a = record.get("assessment") or {}
    statuses = record.get("statuses") or {}
    results = sorted(a.get("results") or [], key=lambda r: RESULT_ORDER.get(r.get("status"), 9))
    rows = []
    for r in results[:CHAT_RESULTS]:
        st = statuses.get(adv.result_key(r)) or {}
        rows.append({"제품": r.get("product_label", ""), "자산": r.get("asset", ""), "위치": r.get("location", ""),
                     "현재 버전": r.get("version", ""), "판정": adv.STATUS_LABELS.get(r.get("status"), r.get("status")),
                     "근거": str(r.get("reason", ""))[:400], "목표 버전": r.get("target", ""),
                     "조치 상태": action_label(r, st), "메모": str(st.get("note", ""))[:300]})
    return {
        "권고문": {"제목": record.get("title", ""), "권고일": record.get("date", ""), "CVE": record.get("cves", [])[:60],
                "심각도": dict(list((record.get("severity") or {}).items())[:30]),
                "사람 확인 완료": bool(record.get("confirmed")),
                "추출 경고": [w.get("message", "") for w in record.get("warnings") or []][:20],
                "제품": [{k: p.get(k) for k in ("label", "key", "search", "affected", "fixed", "rows") if p.get(k)}
                       for p in record.get("products") or []][:30],
                "권고 조치사항": [{"내용": x.get("text", ""), "완료": bool(x.get("done"))} for x in record.get("actions") or []][:30],
                "참고 URL": [x.get("url") for x in record.get("references") or []][:20]},
        "판정": {"판정 시각": a.get("assessed_at") or "판정 전", "요약": a.get("summary"),
               "수집 메모": a.get("collect_notes", [])[:10],
               "결과": rows, "생략한 결과 수": max(0, len(results) - CHAT_RESULTS)},
        "원문 발췌": str(record.get("text", ""))[:CHAT_TEXT],
    }


def posture_context(host=None, advisory_id=None):
    """What the model sees in the asset security view, optionally focused on one system and/or advisory."""
    data = posture()
    hosts = [s["host"] for s in data["systems"]]
    if host and host not in hosts:
        raise KeyError("시스템을 찾을 수 없습니다.")
    if advisory_id and not any(a["id"] == advisory_id for a in data["advisories"]):
        raise KeyError("권고문을 찾을 수 없습니다.")

    def item(i, system=None):
        return {**({"시스템": system} if system else {}), "제품": i["product_label"], "위치": i["location"],
                "현재 버전": i["version"], "목표 버전": i["target"], "판정": adv.STATUS_LABELS.get(i["status"], i["status"]),
                "근거": i["reason"][:300], "조치 상태": ACTION_STATUSES.get(i["action"], "조치 전" if i["status"] in ("affected", "review") else "-"),
                "메모": i["note"][:200]}

    advisories, open_items = [], []
    for a in data["advisories"]:
        cells = data["cells"].get(a["id"])
        row = {"권고문": a["title"], "권고일": a["date"], "CVE 수": a["cves"], "제품": a["products"],
               "확인 완료": a["confirmed"], "판정 시각": a["assessed_at"] or "판정 전"}
        if cells:
            row["시스템별 상태"] = {h: CELL_LABELS[c["state"]] + (f" (미조치 {c['open']}건)" if c["open"] else "")
                               for h, c in cells.items()}
        if a["common"]:
            row["시스템과 무관한 확인 항목"] = [item(i) for i in a["common"]][:10]
        advisories.append(row)
        for h, c in (cells or {}).items():
            for i in c["items"]:
                if i["status"] in ("affected", "review") and i["action"] not in ("done", "exception", "verified"):
                    open_items.append({"권고문": a["title"], **item(i, h)})
    context = {"보유 시스템": [{"시스템": s["host"], "OS": s["os"], "패키지 관리자": s["manager"],
                             "목록 가져온 시각": s["imported_at"], "대상 제품 수": s["assets"]} for s in data["systems"]],
               "권고문별 현황": advisories, "남은 조치 항목": open_items[:CHAT_RESULTS],
               "생략한 남은 조치 수": max(0, len(open_items) - CHAT_RESULTS)}
    if host or advisory_id:
        focus = []
        for a in data["advisories"]:
            if advisory_id and a["id"] != advisory_id:
                continue
            for h, c in (data["cells"].get(a["id"]) or {}).items():
                if host and h != host:
                    continue
                focus += [{"권고문": a["title"], **item(i, h)} for i in c["items"]]
        context["질문 대상"] = {"시스템": host or "전체", "권고문": next((a["title"] for a in data["advisories"]
                                                               if a["id"] == advisory_id), "전체"),
                            "항목": focus[:CHAT_RESULTS]}
    return context


def rename_system(old, new):
    """Rename an imported server and carry its assessment results and action statuses over to the new name."""
    data, id_map = assets.rename_import(old, new)
    old, new = assets.clean_host(old), assets.clean_host(new)
    if not id_map and old == new:
        return data
    prefix = old + " · "
    with LOCK:
        for record in all_records():
            changed, result_map = False, {}
            for r in (record.get("assessment") or {}).get("results") or []:
                if r.get("source") != "import" or not str(r.get("location", "")).startswith(prefix):
                    continue
                aid = r.get("asset_id", "")
                if aid in id_map:
                    result_map[aid] = id_map[aid]
                elif aid.startswith("pkg-"):  # found by name search: id built from host and package name
                    result_map[aid] = "pkg-" + re.sub(r"[^\w.-]", "_", f"{new}-{r.get('asset', '')}")[:140]
                r["asset_id"] = result_map.get(aid, aid)
                r["location"] = new + r["location"][len(old):]
                r["plan"] = [s.replace(f"[{old}]", f"[{new}]") for s in r.get("plan") or []]
                changed = True
            statuses = record.get("statuses") or {}
            for key in list(statuses):
                aid, sep, product = key.partition("|")
                if sep and aid in result_map:
                    statuses[result_map[aid] + "|" + product] = statuses.pop(key)
                    changed = True
            if changed:
                save(record)
    return data
