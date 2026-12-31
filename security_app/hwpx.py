"""Text extraction for Hancom HWPX documents (KS X 6101 / OWPML: a ZIP of XML sections).

Tables are rendered like ``pdftotext -layout`` output — one line per cell line, columns padded so they
line up — so the advisory parser reads HWPX and PDF advisories the same way. Only the standard library is
used; documents with DTDs or entity declarations are refused.
"""
import io
import re
import xml.etree.ElementTree as ET  # nosemgrep  # DTD and entity declarations are refused first (refuse_dtd)
import zipfile
from xml.parsers import expat  # nosemgrep  # used only to refuse DTDs before ElementTree parses

HP = "{http://www.hancom.co.kr/hwpml/2011/paragraph}"
DTD_ERROR = "HWPX 본문에 허용하지 않는 XML 선언(DTD)이 있습니다."


def refuse_dtd(data):
    """Refuse DOCTYPE and entity declarations in any encoding (UTF-16, EBCDIC...), as defusedxml does:
    expat reports them after decoding, so a byte search alone cannot be bypassed by re-encoding."""
    parser = expat.ParserCreate()

    def refuse(*_):
        raise ValueError(DTD_ERROR)
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(data, True)
    except ValueError as e:  # ours, or an encoding expat cannot read ("multi-byte encodings are not supported")
        if str(e) == DTD_ERROR:
            raise
        raise ValueError("HWPX 본문 XML을 읽지 못했습니다.") from e
    except expat.ExpatError as e:
        raise ValueError("HWPX 본문 XML을 읽지 못했습니다.") from e
MAX_ENTRIES = 500
MAX_XML = 30 * 1024 * 1024      # one section
MAX_TOTAL = 80 * 1024 * 1024    # all sections together
COLUMN_GAP = 4
SECTION_RE = re.compile(r"Contents/section(\d+)\.xml")


def is_hwpx(raw):
    """True for a ZIP whose mimetype or layout is HWPX."""
    if raw[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = z.namelist()
            if "mimetype" in names and z.getinfo("mimetype").file_size < 100:
                if z.read("mimetype").strip() == b"application/hwp+zip":
                    return True
            return any(SECTION_RE.fullmatch(n) for n in names)
    except zipfile.BadZipFile:
        return False


def extract(raw):
    """Return the document text with tables laid out in columns. Raises ValueError on unusable files."""
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as e:
        raise ValueError("HWPX 파일을 열 수 없습니다.") from e
    with z:
        infos = z.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ValueError("HWPX 파일 구성이 비정상적입니다.")
        sections = sorted((int(m.group(1)), i) for i in infos if (m := SECTION_RE.fullmatch(i.filename)))
        if not sections:
            raise ValueError("HWPX 본문(Contents/section*.xml)을 찾지 못했습니다.")
        total, lines = 0, []
        for _, info in sections:
            if info.file_size > MAX_XML or total + info.file_size > MAX_TOTAL:
                raise ValueError("HWPX 본문이 너무 큽니다.")
            total += info.file_size
            data = z.read(info)
            if len(data) > MAX_XML:  # the header's size may lie
                raise ValueError("HWPX 본문이 너무 큽니다.")
            if re.search(rb"<!(?:DOCTYPE|ENTITY)", data[:4096] + data[-4096:]) or b"<!ENTITY" in data:
                raise ValueError(DTD_ERROR)
            refuse_dtd(data)
            try:
                root = ET.fromstring(data)
            except ET.ParseError as e:
                raise ValueError("HWPX 본문 XML을 읽지 못했습니다.") from e
            for p in root.findall(HP + "p"):
                lines += paragraph_lines(p)
    return "\n".join(line.rstrip() for line in lines)


def sublists(el):
    """Text containers (text boxes, captions) inside a control, not descending into tables."""
    for c in el:
        if c.tag == HP + "subList":
            yield c
        elif c.tag != HP + "tbl":
            yield from sublists(c)


def paragraph_lines(p):
    """Lines of one paragraph. Tables and text boxes inside it become their own lines."""
    lines, buf = [], []

    def flush():
        if buf:
            lines.extend("".join(buf).split("\n"))
            buf.clear()

    for run in p.findall(HP + "run"):
        for child in run:
            if child.tag == HP + "t":
                buf.append(child.text or "")
                for c in child:
                    if c.tag == HP + "tab":
                        buf.append("    ")
                    elif c.tag == HP + "lineBreak":
                        buf.append("\n")
                    elif c.tag in (HP + "nbSpace", HP + "fwSpace"):
                        buf.append(" ")
                    buf.append(c.tail or "")
            elif child.tag == HP + "tbl":
                flush()
                lines += table_lines(child)
            else:
                for sub in sublists(child):
                    flush()
                    for q in sub.findall(HP + "p"):
                        lines += paragraph_lines(q)
    flush()
    return lines


def cell_lines(tc):
    sub = tc.find(HP + "subList")
    if sub is None:
        return []
    out = []
    for p in sub.findall(HP + "p"):
        out += [re.sub(r"\s+", " ", x).strip() for x in paragraph_lines(p)]
    while out and not out[-1]:
        out.pop()
    while out and not out[0]:
        out.pop(0)
    return out


def table_lines(tbl):
    """Lay a table out in padded columns; a cell's paragraphs stack on consecutive lines."""
    grid = []
    for tr in tbl.findall(HP + "tr"):
        row = []
        for n, tc in enumerate(tr.findall(HP + "tc")):
            addr, span = tc.find(HP + "cellAddr"), tc.find(HP + "cellSpan")
            col = int(addr.get("colAddr", n)) if addr is not None else n
            cols = int(span.get("colSpan", 1)) if span is not None else 1
            row.append((col, max(cols, 1), cell_lines(tc)))
        grid.append(row)
    if not grid:
        return []
    ncols = max((c + s for row in grid for c, s, _ in row), default=0)
    width = [0] * ncols
    for row in grid:
        for col, cols, text in row:
            if cols == 1:
                width[col] = max([width[col]] + [len(x) for x in text])
    starts, pos = [], 0
    for w in width:
        starts.append(pos)
        pos += (w + COLUMN_GAP) if w else 0
    out = []
    for row in grid:
        height = max((len(text) for _, _, text in row), default=0)
        for i in range(height):
            line = ""
            for col, _, text in sorted(row):
                # A one-line cell beside a multi-line one (an OS name beside two version lines) names every line
                # of the row, so each line reads as a complete table row.
                cell = text[0] if len(text) == 1 else text[i] if i < len(text) else ""
                if cell:
                    if len(line) < starts[col]:
                        line = line.ljust(starts[col])
                    elif line:  # an earlier cell overflowed into this column
                        line += " " * COLUMN_GAP
                    line += cell
            out.append(line)
    return out
