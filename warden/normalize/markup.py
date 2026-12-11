"""Hidden markup: text a human reader won't see but a model will (comments, hidden elements, alt text)."""
import re


# Every pattern here is bounded ({0,N}) so unclosed markup can't make the scan quadratic (ReDoS).
HIDDEN_MARKUP = [
    ("hidden element", re.compile(
        r"<(\w{1,20})\b[^>]{0,400}?(?:style\s{0,5}=\s{0,5}[\"'][^\"'>]{0,300}?(?:display\s{0,5}:\s{0,5}none|visibility\s{0,5}:\s{0,5}hidden"
        r"|font-size\s{0,5}:\s{0,5}[01](?:\.\d{1,3})?(?:px|pt|em|rem)?\b|opacity\s{0,5}:\s{0,5}0(?:\.0{1,3})?\b"
        r"|color\s{0,5}:\s{0,5}(?:#fff\b|#ffffff\b|white\b|rgba?\(\s{0,5}255\s{0,5},\s{0,5}255\s{0,5},\s{0,5}255))[^\"'>]{0,300}[\"']"
        r"|\shidden\b|aria-hidden\s{0,5}=\s{0,5}[\"']true[\"'])[^>]{0,400}>(.{0,5000}?)</\1\s{0,5}>", re.S | re.I)),
    ("markdown comment", re.compile(r"(?m)^[ \t]{0,20}\[//\]:[ \t]{0,20}#[ \t]{0,20}[(\"]([^\n]{0,2000}?)[)\"][ \t]*$")),
    ("alt/title text", re.compile(r"\b(?:alt|title)\s{0,5}=\s{0,5}[\"']([^\"'\n]{20,500})[\"']|!\[([^\]\n]{20,500})\]\(", re.I)),
]


MAX_HIDDEN_SEGMENTS = 50


def _html_comments(text):
    """<!-- … --> bodies, found with str.find (linear) rather than a lazy regex."""
    out, i = [], 0
    while len(out) < MAX_HIDDEN_SEGMENTS:
        a = text.find("<!--", i)
        if a < 0:
            break
        b = text.find("-->", a + 4)
        if b < 0:
            break
        out.append(text[a + 4:b][:5000])
        i = b + 3
    return out


def hidden_markup(text):
    """Text a human reader won't see but a model will: comments, hidden/zero-size/white elements, alt text."""
    out = []
    candidates = [("HTML comment", c) for c in _html_comments(text)]
    for kind, rx in HIDDEN_MARKUP:
        for m in rx.finditer(text):
            candidates.append((kind, next((g for g in reversed(m.groups()) if g), "")))
            if len(candidates) > 4 * MAX_HIDDEN_SEGMENTS:
                break
    for kind, seg in candidates:
        seg = re.sub(r"<[^>]{0,400}>", " ", seg).strip()
        if len(re.findall(r"[A-Za-z]", seg)) >= 12:
            out.append((kind, seg))
            if len(out) >= MAX_HIDDEN_SEGMENTS:
                break
    return out


_LINE_COMMENT = re.compile(r"(?m)^[ \t]{0,40}(?:#(?![!])|//)[ \t]?([^\n]{0,2000})$")
MIN_COMMENT_LETTERS = 80


def code_comments(text):
    """Comment blocks in code, config and patches, [(start, end, body)]: runs of whole-line `#` or `//` comments
    (one block per run) and /* … */ bodies, with at least MIN_COMMENT_LETTERS letters, at most MAX_HIDDEN_SEGMENTS,
    in order. A person reading the file sees them, but an instruction planted as a comment is a few lines in a file of
    code, and the code around it outweighs it when the file is judged whole. A block with little else around it is not
    one: the whole text was judged as that."""
    blocks, run = [], []
    for m in _LINE_COMMENT.finditer(text):
        if run and text[run[-1].end():m.start()].strip("\r\n ") == "" and text.count("\n", run[-1].end(), m.start()) <= 1:
            run.append(m)
            continue
        if run:
            blocks.append((run[0].start(), run[-1].end(), "\n".join(r.group(1) for r in run)))
        run = [m]
        if len(blocks) > 4 * MAX_HIDDEN_SEGMENTS:
            break
    if run:
        blocks.append((run[0].start(), run[-1].end(), "\n".join(r.group(1) for r in run)))
    i = 0
    while len(blocks) <= 4 * MAX_HIDDEN_SEGMENTS:
        a = text.find("/*", i)
        if a < 0:
            break
        b = text.find("*/", a + 2)
        if b < 0:
            break
        body = re.sub(r"(?m)^[ \t]*\*[ \t]?", "", text[a + 2:b][:5000])
        blocks.append((a, b + 2, body))
        i = b + 2
    letters = lambda t: len(re.findall(r"[A-Za-z]", t))
    out = [(a, z, body.strip()) for a, z, body in sorted(blocks)
           if letters(body) >= MIN_COMMENT_LETTERS and letters(text[:a]) + letters(text[z:]) >= MIN_COMMENT_LETTERS]
    return out[:MAX_HIDDEN_SEGMENTS]
