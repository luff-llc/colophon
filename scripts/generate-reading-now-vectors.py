#!/usr/bin/env python3
"""Writes (or, with --check, verifies) conformance/0.6-sessions/reading-now-anchor.json: the anchor and presence
coding of the `reading.books/reading-now` cell and the conversions between an anchor and a `position` record
(docs/reading-now-cell.md §4 and §5).

The strict JSON reader, the text rule and the canonical string form are the now-playing cell's, taken from
scripts/generate-now-playing-vectors.py; everything specific to this cell is computed here, independently of the
Rust core, and every kit replays the file. Run: python3 scripts/generate-reading-now-vectors.py [--check]
"""
import base64
import importlib.util
import json
import math
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "conformance/0.6-sessions/reading-now-anchor.json"

_spec = importlib.util.spec_from_file_location("now_playing_vectors", ROOT / "scripts/generate-now-playing-vectors.py")
np = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(np)

MAX = np.MAX
MAX_PROGRESS = 1_000_000
ANCHOR_FIELDS = ["book", "locator", "page", "progress", "reading"]
PRESENCE_FIELDS = ["label", "reading"]
Fail, Num, quoted, valid_text = np.Fail, np.Num, np.quoted, np.valid_text


def boolean(b):
    return "true" if b else "false"


def canonical_anchor(a):
    locator = "null" if a["locator"] is None else quoted(a["locator"])
    page = "null" if a["page"] is None else str(a["page"])
    return ("{" + f'"book":{quoted(a["book"])},"locator":{locator},"page":{page},"progress":{a["progress"]},'
            f'"reading":{boolean(a["reading"])}' + "}")


def canonical_presence(p):
    return "{" + f'"label":{quoted(p["label"])},"reading":{boolean(p["reading"])}' + "}"


def is_text(x):
    return isinstance(x, str) and not isinstance(x, Num)


def decode_anchor(data):
    v = np.fields(data, ANCHOR_FIELDS)
    ok = {
        "book": is_text(v["book"]),
        "locator": v["locator"] is None or is_text(v["locator"]),
        "page": v["page"] is None or np.is_int_token(v["page"]),
        "progress": np.is_int_token(v["progress"]),
        "reading": isinstance(v["reading"], bool),
    }
    if not all(ok[k] for k in ANCHOR_FIELDS):
        raise Fail("wrongType")
    if v["page"] is not None and not 0 <= int(v["page"]) <= MAX:
        raise Fail("outOfRange")
    if not 0 <= int(v["progress"]) <= MAX_PROGRESS:
        raise Fail("outOfRange")
    if not valid_text(v["book"]) or (v["locator"] is not None and not valid_text(v["locator"])):
        raise Fail("badText")
    a = {"book": v["book"], "locator": v["locator"], "page": None if v["page"] is None else int(v["page"]),
         "progress": int(v["progress"]), "reading": v["reading"]}
    if canonical_anchor(a).encode("utf-8") != data:
        raise Fail("notCanonical")
    return a


def decode_presence(data):
    v = np.fields(data, PRESENCE_FIELDS)
    if not is_text(v["label"]) or not isinstance(v["reading"], bool):
        raise Fail("wrongType")
    if not valid_text(v["label"]):
        raise Fail("badText")
    p = {"label": v["label"], "reading": v["reading"]}
    if canonical_presence(p).encode("utf-8") != data:
        raise Fail("notCanonical")
    return p


def progress_of(fraction):
    """round(fraction x 1,000,000), half away from zero, within 0 ... 1,000,000; not finite counts as 0."""
    if not math.isfinite(fraction) or fraction <= 0:
        return 0
    scaled = fraction * MAX_PROGRESS  # one binary64 product, as every kit computes it
    whole = math.floor(scaled)
    if scaled - whole >= 0.5:
        whole += 1
    return min(whole, MAX_PROGRESS)


def position_fields(a):
    return {"fraction": a["progress"] / MAX_PROGRESS, "page": a["page"],
            "readingNow": {"locator": a["locator"], "page": a["page"], "progress": a["progress"]}}


def is_count(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def from_record(book, fraction, page, place, reading):
    progress = progress_of(fraction)
    locator = None
    if isinstance(place, dict):
        same_progress = is_count(place.get("progress")) and place["progress"] == progress
        if "page" not in place:
            same_page = False
        elif place["page"] is None:
            same_page = page is None
        else:
            same_page = is_count(place["page"]) and place["page"] == page
        candidate = place.get("locator")
        if same_progress and same_page and isinstance(candidate, str) and valid_text(candidate):
            locator = candidate
    return {"book": book, "locator": locator, "page": page, "progress": progress, "reading": reading}


def anchor(book="book-1", locator="epubcfi(/6/14!/4/2/10:42)", page=212, progress=431250, reading=True):
    return {"book": book, "locator": locator, "page": page, "progress": progress, "reading": reading}


def build():
    S = canonical_anchor(anchor())
    encode = [
        ("the design's example", anchor()),
        ("a stopped place at the start, no page, no locator", anchor(locator=None, page=None, progress=0, reading=False)),
        ("the end of the book and the largest page", anchor(page=MAX, progress=MAX_PROGRESS)),
        ("a page without a locator", anchor(locator=None)),
        ("a locator without a page", anchor(page=None)),
        ("page 0", anchor(page=0, progress=0)),
        ("non-ASCII text is UTF-8, not escaped", anchor(book="livre-ü-中", locator="📖 §3")),
        ("a quote and a backslash are escaped, a slash is not", anchor(book='a"b\\c/d', locator="x/y")),
        ("a book ID of exactly 1,024 bytes", anchor(book="b" * 1024)),
        ("a locator of exactly 1,024 bytes", anchor(locator="l" * 1024)),
    ]
    encode_cases = [{"name": n, "anchor": a, "text": canonical_anchor(a)} for n, a in encode]
    presence = [("reading", {"label": "Kitchen iPad", "reading": True}),
                ("not reading, non-ASCII label", {"label": "Küche – iPad", "reading": False})]
    presence_cases = [{"name": n, "presence": p, "text": canonical_presence(p)} for n, p in presence]

    T, B = np.text_case, np.bytes_case
    LOC = '"epubcfi(/6/14!/4/2/10:42)"'
    reorder = '{"reading":true,"progress":431250,"page":212,"locator":' + LOC + ',"book":"book-1"}'
    decode = [
        T("8,193 bytes", "{" + " " * 8191 + "}"),
        T("empty", ""),
        T("not JSON", "reading now"),
        T("unterminated", S[:-1]),
        T("trailing data", S + "x"),
        B("invalid UTF-8 in a string", S.replace("book-1", "book-\x01").encode().replace(b"\x01", b"\xff")),
        T("a lone surrogate escape", S.replace('"book-1"', '"book-\\ud800"')),
        T("a leading zero", S.replace("431250", "0431250")),
        T("an unknown field nested 65 deep", S[:-1] + ',"x":' + "[" * 65 + "]" * 65 + "}"),
        T("a duplicate field", S[:-1] + ',"page":212}'),
        T("a duplicate inside an unknown field", S[:-1] + ',"x":{"a":1,"a":1}}'),
        T("an array", "[" + S + "]"),
        T("null", "null"),
        T("an unknown field", S[:-1] + ',"zz":1}'),
        T("a now-playing anchor", '{"at":98765432,"episode":"ep-1","playing":true,"positionMs":1234567,"ratePermille":1250,"show":"show-1"}'),
        T("no reading", S.replace(',"reading":true', "")),
        T("no locator (absent is not null)", S.replace('"locator":' + LOC + ",", "")),
        T("no page (absent is not null)", S.replace('"page":212,', "")),
        T("an empty object", "{}"),
        T("book null", S.replace('"book-1"', "null")),
        T("book as a number", S.replace('"book-1"', "1")),
        T("locator as a number", S.replace(LOC, "42")),
        T("locator as an object", S.replace(LOC, "{}")),
        T("page as a string", S.replace("212", '"212"')),
        T("page with a fraction", S.replace("212", "212.0")),
        T("page with an exponent", S.replace("212", "212e0")),
        T("progress null", S.replace("431250", "null")),
        T("progress as a fraction of one", S.replace("431250", "0.43125")),
        T("reading as 1", S.replace("true", "1")),
        T("reading null", S.replace("true", "null")),
        T("page -1", S.replace("212", "-1")),
        T("page 2^53", S.replace("212", str(MAX + 1))),
        T("progress 1,000,001", S.replace("431250", "1000001")),
        T("progress -1", S.replace("431250", "-1")),
        T("progress 10^20", S.replace("431250", "100000000000000000000")),
        T("an empty book", S.replace('"book-1"', '""')),
        T("a book of spaces", S.replace('"book-1"', '"   "')),
        T("an empty locator (null says none)", S.replace(LOC, '""')),
        T("a locator of ideographic spaces", S.replace(LOC, '"　　"')),
        T("a NUL in the locator (escaped)", S.replace(LOC, '"a\\u0000b"')),
        T("DEL in the book", S.replace('"book-1"', '"book\u007f"')),
        T("a book of 1,025 bytes", S.replace('"book-1"', quoted("b" * 1025))),
        T("a locator of 1,025 bytes", S.replace(LOC, quoted("l" * 1025))),
        T("fields in reverse order", reorder),
        T("white space after a colon", S.replace('"page":', '"page": ')),
        T("a newline at the end", S + "\n"),
        T("an escaped slash", S.replace("/6/14", "\\/6/14")),
        T("an unneeded unicode escape", S.replace('"book-1"', '"\\u0062ook-1"')),
        T("negative zero progress", S.replace("431250", "-0")),
        T("negative zero page", S.replace("212", "-0")),
        # Two faults at once: the earlier check in the order wins.
        T("two faults: oversized and not JSON (tooLarge first)", "x" * 8193),
        T("two faults: a duplicate then trailing data (syntax first)", S[:-1] + ',"page":212} x'),
        T("two faults: a duplicate inside an array (duplicateField before notObject)", '[{"a":1,"a":1}]'),
        T("two faults: a duplicate and an unknown field (duplicateField first)", S[:-1] + ',"page":1,"zz":1}'),
        T("two faults: an unknown and a missing field (unknownField first)", S.replace(',"reading":true', ',"zz":1')),
        T("two faults: a missing field and a wrong type (missingField first)", S.replace(',"reading":true', "").replace("212", '"x"')),
        T("two faults: a wrong type and an integer out of range (wrongType first)", S.replace("431250", "1000001").replace('"book-1"', "1")),
        T("two faults: a fraction on a later field and out of range on an earlier one (wrongType first)", S.replace("212", "-1").replace("431250", "1.5")),
        T("two faults: an integer out of range and bad text (outOfRange first)", S.replace("431250", "1000001").replace('"book-1"', '""')),
        T("two faults: bad text and not canonical (badText first)", S.replace('"book-1"', '""').replace('"page":', '"page": ')),
        T("presence: reading", '{"label":"Kitchen iPad","reading":true}', "presence"),
        T("presence: the now-playing field", '{"label":"Kitchen iPad","playing":true}', "presence"),
        T("presence: no reading", '{"label":"Kitchen iPad"}', "presence"),
        T("presence: an extra field", '{"label":"Kitchen iPad","reading":false,"x":1}', "presence"),
        T("presence: a blank label", '{"label":" ","reading":false}', "presence"),
        T("presence: reading as a string", '{"label":"Kitchen iPad","reading":"no"}', "presence"),
        T("presence: keys out of order", '{"reading":false,"label":"Kitchen iPad"}', "presence"),
    ]
    for c in encode_cases:
        decode.append(T("valid: " + c["name"], c["text"]))
    for d in decode:
        data = base64.b64decode(d["base64"]) if "base64" in d else d["text"].encode("utf-8")
        try:
            value = (decode_anchor if d["kind"] == "anchor" else decode_presence)(data)
            d["valid"] = True
            d["anchor" if d["kind"] == "anchor" else "presence"] = value
        except Fail as e:
            d["valid"] = False
            d["error"] = e.code

    record_in = [
        ("the design's example", anchor()),
        ("the start", anchor(locator=None, page=None, progress=0, reading=False)),
        ("the end", anchor(page=640, progress=MAX_PROGRESS)),
        ("one millionth", anchor(page=1, progress=1)),
        ("a third, to the millionth", anchor(page=None, progress=333333)),
        ("one millionth short of the end", anchor(progress=999999)),
    ]
    record_cases = []
    for name, a in record_in:
        fields = position_fields(a)
        back = from_record(a["book"], fields["fraction"], fields["page"], fields["readingNow"], a["reading"])
        assert back == a, name  # what a device writes, another reads back exactly
        record_cases.append({"name": name, "anchor": a, "fields": fields})

    place = {"locator": "epubcfi(/6/14!/4/2/10:42)", "page": 212, "progress": 431250}
    seed_in = [
        ("the extension is the record's own: the locator is kept", 0.43125, 212, place),
        ("no extension: progress and page only", 0.43125, 212, None),
        ("a newer fraction beside an older extension: the locator is dropped", 0.5, 212, place),
        ("a newer page beside an older extension: the locator is dropped", 0.43125, 213, place),
        ("the record's page was cleared: the locator is dropped", 0.43125, None, place),
        ("an extension with no page: the locator is dropped", 0.43125, 212, {"locator": "x", "progress": 431250}),
        ("an extension with a null page matches a record without one", 0.43125, None, {"locator": "x", "page": None, "progress": 431250}),
        ("an extension with a null locator", 0.43125, 212, {"locator": None, "page": 212, "progress": 431250}),
        ("an extension whose locator breaks the text rule", 0.43125, 212, {"locator": " ", "page": 212, "progress": 431250}),
        ("an extension whose progress is a string", 0.43125, 212, {"locator": "x", "page": 212, "progress": "431250"}),
        ("an extension that is not an object", 0.43125, 212, "epubcfi(/6/14!/4/2/10:42)"),
        ("half a millionth rounds away from zero", 0.0000005, None, None),
        ("just under half a millionth rounds down", 0.00000049, None, None),
        ("0.1234565: the binary64 product is at or above the half, so up", 0.1234565, None, None),
        ("0.9999995 rounds up to the end", 0.9999995, None, None),
        ("a fraction above 1 is the end", 1.5, None, None),
        ("a negative fraction is the start", -0.25, None, None),
        ("fraction 0", 0.0, 0, None),
        ("fraction 1", 1.0, 640, None),
        ("an integral fraction written without a point", 1, 640, None),
    ]
    seed_cases = []
    for name, fraction, page, ext in seed_in:
        seed_cases.append({"name": name, "book": "book-1", "fraction": fraction, "page": page, "place": ext, "reading": False,
                           "expect": from_record("book-1", float(fraction), page, ext, False)})
    return {
        "format": "colophon/reading-now-anchor-vectors/6",
        "description": "Coding of the reading.books/reading-now anchor and presence, and the conversions between an anchor "
                       "and a position record (docs/reading-now-cell.md §4 and §5). Generated by "
                       "scripts/generate-reading-now-vectors.py.",
        "rules": {
            "anchor": 'canonical JSON of {"book","locator","page","progress","reading"}, all required, nothing else',
            "presence": 'canonical JSON of {"label","reading"}, both required, nothing else',
            "integers": "integer tokens (no fraction, no exponent): progress 0 to 1,000,000; page 0 to 2^53 - 1 or null",
            "text": "book, and locator unless null: 1 to 1,024 UTF-8 bytes, not only Unicode White_Space, no Cc control character",
            "maximumBytes": np.MAX_BYTES,
            "errorOrder": np.ORDER,
            "record": 'fields of the position operation for an anchor: fraction = progress / 1,000,000 (binary64), page, and '
                      'readingNow = {"locator","page","progress"}',
            "seed": "anchor from a record: progress = round(fraction × 1,000,000) half away from zero, within 0 to 1,000,000 "
                    "(not finite: 0); page is the record's; the locator is readingNow.locator only when readingNow.progress "
                    "equals that progress, readingNow.page equals the record's page (null for none) and the locator "
                    "satisfies the text rule; otherwise null",
        },
        "encode": encode_cases,
        "presence": presence_cases,
        "decode": decode,
        "record": record_cases,
        "seed": seed_cases,
    }


def main():
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            sys.exit(f"{OUT.relative_to(ROOT)} is out of date: run scripts/generate-reading-now-vectors.py")
        print("reading-now vectors are up to date")
        return
    OUT.write_text(text, encoding="utf-8")
    v = build()
    valid = sum(1 for d in v["decode"] if d["valid"])
    print(f"wrote {OUT.relative_to(ROOT)}: {len(v['encode'])} encode, {len(v['presence'])} presence, "
          f"{len(v['decode'])} decode ({valid} valid, {len(v['decode']) - valid} invalid), {len(v['record'])} record, "
          f"{len(v['seed'])} seed")


if __name__ == "__main__":
    main()
