"""Archive of every LLM exchange per job (보안점검 안내서: 점검 이력 존안).

Stores the masked messages Sentinel sent, the raw (masked) reply including any reasoning text,
and errors. System prompts are stored once and referenced by hash. Files live outside the
reports folder so they are never loaded as jobs.
"""
import datetime
import hashlib
import json
import re
import threading

from .scanning import redact
from .storage import DATA, atomic_json

LOCK = threading.Lock()
MAX_TEXT = 60000
MAX_ENTRIES = 400


def path(job_id):
    # Scan jobs use their id; advisory chats use "adv-<id>", the asset posture view "posture".
    if not re.fullmatch(r"(?:adv-)?[0-9a-f]{24}|posture", str(job_id or "")):
        raise ValueError("작업 ID가 올바르지 않습니다.")
    return DATA / "llm-logs" / f"{job_id}.json"


def load(job_id):
    p = path(job_id)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def record(trace, settings, messages, response=None, error=None):
    """Append one exchange. ``trace`` = {"job", "stage", optional "finding", "actor", "secrets"}."""
    if not trace or not trace.get("job"):
        return
    secrets = [settings.get("api_key", ""), *trace.get("secrets", ())]
    with LOCK:
        p = path(trace["job"])
        data = load(trace["job"]) or {"job_id": trace["job"], "systems": {}, "entries": [], "truncated": 0}
        if len(data["entries"]) >= MAX_ENTRIES:
            data["truncated"] += 1
        else:
            turns = []
            for m in messages:
                text = redact(m["content"], secrets)
                if m["role"] == "system":
                    digest = hashlib.sha256(text.encode()).hexdigest()[:16]
                    data["systems"].setdefault(digest, text[:MAX_TEXT])
                    turns.append({"role": "system", "ref": digest})
                else:
                    turns.append({"role": m["role"], "content": text[:MAX_TEXT]})
            data["entries"].append({
                "at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "stage": trace.get("stage"),
                "finding": trace.get("finding"), "actor": trace.get("actor"), "model": settings.get("model"),
                "messages": turns, "response": redact(response, secrets)[:MAX_TEXT] if response is not None else None,
                "error": redact(error, secrets)[:500] if error else None})
        atomic_json(p, data)
