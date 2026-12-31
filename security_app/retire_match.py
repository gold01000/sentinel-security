"""Standalone retire.js signature matcher run in a child process with a timeout.

Reads {"repos": [path, ...], "units": [{"id", "name", "text", "uris"}]} as JSON on stdin and
writes {"matches": [...], "skipped_patterns": n} to stdout. Uses only the standard library so
it can run with ``python3 -E -s`` and never imports project code. Signatures are applied as
regular expressions only; no scanned code is executed.
"""
import hashlib
import json
import re
import sys

VERSION = r"[0-9][0-9.a-z_\-]+"


def load(paths):
    merged = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for name, entry in json.load(f).items():
                if name == "retire-example":
                    continue
                target = merged.setdefault(name, {"extractors": {}, "vulnerabilities": []})
                target["vulnerabilities"].extend(entry.get("vulnerabilities") or [])
                for kind, values in (entry.get("extractors") or {}).items():
                    if kind == "hashes":
                        target["extractors"].setdefault("hashes", {}).update(values or {})
                    elif isinstance(values, list):
                        target["extractors"].setdefault(kind, []).extend(values)
    return merged


def compile_rules(repo):
    rules, skipped = [], 0
    for lib, entry in repo.items():
        ex = entry["extractors"]
        for kind in ("filecontent", "filename", "uri"):
            for pattern in ex.get(kind, []):
                try:
                    rules.append((lib, kind, re.compile(pattern.replace("§§version§§", VERSION)), None))
                except re.error:
                    skipped += 1
        for spec in ex.get("filecontentreplace", []):
            # Format: /regex/replacement/ where replacement uses $1-style groups.
            parts = re.match(r"^/(.*[^\\])/(.*)/$", spec)
            if not parts:
                skipped += 1
                continue
            try:
                compiled = re.compile(parts.group(1).replace("§§version§§", VERSION))
            except re.error:
                skipped += 1
                continue
            rules.append((lib, "filecontentreplace", compiled, re.sub(r"\$(\d)", r"\\\1", parts.group(2))))
    return rules, skipped


def match(units, repo):
    rules, skipped = compile_rules(repo)
    hashes = {h: (lib, v) for lib, e in repo.items() for h, v in e["extractors"].get("hashes", {}).items()}
    found = {}
    for unit in units:
        text = unit.get("text", "")
        # retire.js publishes file hashes as SHA-1: a lookup key, not a signature.
        sha1 = hashlib.sha1(text.encode("utf-8", "surrogatepass"), usedforsecurity=False).hexdigest()  # nosemgrep
        if sha1 in hashes:
            lib, version = hashes[sha1]
            found.setdefault((unit["id"], lib, version), "hash")
        targets = {"filecontent": [text], "filecontentreplace": [text],
                   "filename": [unit.get("name", "").rsplit("/", 1)[-1]], "uri": unit.get("uris", [])}
        for lib, kind, regex, replacement in rules:
            for target in targets[kind]:
                m = regex.search(target)
                if not m:
                    continue
                version = m.expand(replacement) if replacement else (m.group(1) if m.groups() else "")
                if re.fullmatch(VERSION, version or ""):
                    found.setdefault((unit["id"], lib, version), kind)
    return [{"unit": u, "library": lib, "version": v, "via": via} for (u, lib, v), via in found.items()], skipped


def main():
    request = json.load(sys.stdin)
    matches, skipped = match(request["units"], load(request["repos"]))
    json.dump({"matches": matches, "skipped_patterns": skipped}, sys.stdout)


if __name__ == "__main__":
    main()
