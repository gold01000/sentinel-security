"""Products an administrator adds to the advisory catalog without a code change.

Built-in products (advisories.BUILTIN_PRODUCTS) carry special parsing and judging rules and cannot be edited.
A custom product is a plain package-style product: advisory names (aliases) that identify it in a bulletin,
and package or program name patterns (shell-style globs, not regular expressions) that identify it in the
stored installation lists. Its assets are derived from those lists, so adding a product takes effect on every
server already collected or imported, without uploading the lists again.
"""
import datetime
import fnmatch
import hashlib
import json
import re

from . import advisories as adv
from .storage import DATA, LOCK, atomic_json

CATALOG_FILE = DATA / "products.json"
MAX_PRODUCTS = 200
MAX_ALIASES = 10
MAX_PATTERNS = 20
KINDS = ("dpkg", "rpm", "windows")
ALIAS_RE = re.compile(r"^[\w .+#&()/-]{3,60}$")
PATTERN_RE = re.compile(r"^[\w .+*?()\[\]-]{2,80}$")


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def read():
    with LOCK:
        if CATALOG_FILE.exists():
            try:
                data = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("products"), list):
                    return data["products"]
            except (OSError, ValueError):
                pass
        return []


def alias_regex(aliases):
    """Each alias as a whole word or phrase, spacing and case ignored: 'Zabbix Agent' ↔ 'ZABBIX  agent'."""
    parts = [r"\s*".join(re.escape(w) for w in a.split()) for a in aliases]
    return r"(?<![0-9A-Za-z가-힣])(?:" + "|".join(parts) + r")(?![0-9A-Za-z가-힣])"


def glob_regex(patterns):
    return re.compile("|".join(fnmatch.translate(p) for p in patterns), re.I) if patterns else None


def apply(products=None):
    """Install the custom products into the advisory catalog (atomic module-level reassignment)."""
    products = read() if products is None else products
    builtin = list(adv.BUILTIN_PRODUCTS.items())
    # Windows and NVIDIA entries stay last: "Zabbix Agent for Windows" must not read as Windows itself.
    split = next(i for i, (k, _) in enumerate(builtin) if k == "windows")
    custom = {p["key"]: (p["name"], alias_regex(p["aliases"]),
                         sorted({w.lower() for a in p["aliases"] for w in re.findall(r"[A-Za-z]{4,}", a)}))
              for p in products}
    adv.KNOWN_PRODUCTS = dict(builtin[:split]) | custom | dict(builtin[split:])
    adv.CUSTOM_RULES = {kind: [(rx, p["key"]) for p in products if (rx := glob_regex(p.get(kind) or []))]
                        for kind in KINDS}
    return products


def clean_list(value, name, limit, pattern, hint):
    if isinstance(value, str):
        value = re.split(r"[,\n]", value)
    if not isinstance(value, list):
        raise ValueError(f"{name} 형식이 올바르지 않습니다.")
    items = list(dict.fromkeys(str(x).strip() for x in value if str(x).strip()))
    if len(items) > limit:
        raise ValueError(f"{name}은(는) 최대 {limit}개입니다.")
    for item in items:
        if not pattern.fullmatch(item):
            raise ValueError(f"{name} '{item[:40]}'을(를) 쓸 수 없습니다. {hint}")
    return items


def clean(body, existing):
    """Validate one product definition. ``existing`` are the other custom products."""
    name = str(body.get("name", "")).strip()
    if not 2 <= len(name) <= 60 or any(ord(c) < 32 for c in name):
        raise ValueError("제품 이름은 2~60자로 입력하세요.")
    aliases = clean_list(body.get("aliases", []), "권고문 표기", MAX_ALIASES, ALIAS_RE,
                         "3~60자의 글자·숫자·공백과 . + # & ( ) / - 만 쓸 수 있습니다.")
    if not aliases:
        raise ValueError("권고문에서 이 제품을 가리키는 이름(권고문 표기)을 하나 이상 입력하세요.")
    for alias in aliases:
        builtin = next((k for k, (_, rx, _) in adv.BUILTIN_PRODUCTS.items() if re.search(rx, alias, re.I)), "")
        if builtin:
            raise ValueError(f"'{alias}'은(는) 기본 제품 '{adv.BUILTIN_PRODUCTS[builtin][0]}'(으)로 이미 인식됩니다. "
                             "더 구체적인 이름을 쓰세요.")
        for other in existing:
            if re.search(alias_regex(other["aliases"]), alias, re.I) or re.search(alias_regex([alias]), " ".join(other["aliases"]), re.I):
                raise ValueError(f"'{alias}'은(는) 등록된 제품 '{other['name']}'의 권고문 표기와 겹칩니다.")
    result = {"name": name, "aliases": aliases}
    for kind, label in (("dpkg", "Ubuntu·Debian 패키지"), ("rpm", "RHEL 계열 패키지"), ("windows", "Windows 프로그램")):
        items = clean_list(body.get(kind, []), label, MAX_PATTERNS, PATTERN_RE,
                           "글자·숫자와 . + - _ 공백, 와일드카드 * ? [ ]만 쓸 수 있습니다.")
        for item in items:
            if len(re.sub(r"[*?\[\]\s]", "", item)) < 3:
                raise ValueError(f"{label} '{item}'은(는) 너무 넓습니다. 와일드카드 외의 글자를 3자 이상 넣으세요.")
        result[kind] = items
    return result


def new_key(name, taken):
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or hashlib.sha256(name.encode()).hexdigest()[:10]
    key, n = "x-" + slug, 2
    while key in taken:
        key, n = f"x-{slug}-{n}", n + 1
    return key


def save(body, user=""):
    """Create (no key) or update (key) a custom product. Returns (product, all products)."""
    with LOCK:
        products = read()
        key = str(body.get("key") or "").strip()
        current = next((p for p in products if p["key"] == key), None) if key else None
        if key and not current:
            raise ValueError("등록된 제품이 아닙니다. 기본 제품은 수정할 수 없습니다.")
        others = [p for p in products if p is not current]
        product = clean(body, others)
        if current:
            current.update(product, updated_at=now(), updated_by=user)
            product = current
        else:
            if len(products) >= MAX_PRODUCTS:
                raise ValueError(f"추가 제품은 최대 {MAX_PRODUCTS}개입니다.")
            product = {"key": new_key(product["name"], set(adv.BUILTIN_PRODUCTS) | {p["key"] for p in products}),
                       **product, "created_at": now(), "created_by": user}
            products.append(product)
        atomic_json(CATALOG_FILE, {"products": products})
        apply(products)
    return product, products


def delete(key):
    with LOCK:
        products = read()
        kept = [p for p in products if p["key"] != key]
        if len(kept) == len(products):
            raise ValueError("등록된 제품이 아닙니다. 기본 제품은 삭제할 수 없습니다.")
        atomic_json(CATALOG_FILE, {"products": kept})
        apply(kept)
    return kept
