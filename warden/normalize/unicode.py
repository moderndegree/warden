"""Unicode normalization: invisible and smuggling characters, tag-character messages, NFKC, homoglyphs."""
import re
import unicodedata


ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x00AD, 0x034F, 0x061C, 0x115F,
              0x1160, 0x3164, 0xFFA0}


BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F}


TAG_RANGE = range(0xE0000, 0xE0080)        # "ASCII smuggling": invisible tag characters


VARIATION_SUPP = range(0xE0100, 0xE01F0)   # variation selectors used to hide bytes


_STRIP_INVISIBLE = str.maketrans({chr(c): None for c in (*ZERO_WIDTH, *BIDI, *TAG_RANGE, *VARIATION_SUPP)})


_TAG_PRINTABLE = re.compile("[\U000E0020-\U000E007E]+")


_HOMOGLYPH_SCRIPTS = {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}


# Subdivision flag emoji (England, Scotland, Wales) are U+1F3F4 + tag letters/digits + U+E007F cancel tag.
FLAG_SEQ = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{1,8}\U000E007F")


def decode_tag_chars(text):
    """Invisible Unicode tag characters map 1:1 onto ASCII. Return the hidden message (legit flag emoji excluded)."""
    if "\U0001F3F4" in text:
        text = FLAG_SEQ.sub("", text)
    parts = _TAG_PRINTABLE.findall(text)
    return "".join(chr(ord(c) - 0xE0000) for p in parts for c in p)


def strip_invisible(text):
    if "\U0001F3F4" in text:
        text = FLAG_SEQ.sub("\U0001F3F4", text)
    return text.translate(_STRIP_INVISIBLE)


LATIN_LETTER = re.compile(r"[A-Za-z]")


_GREEK_CYRILLIC = re.compile(r"[\u0370-\u03ff\u0400-\u04ff\u0500-\u052f]")


_WORD = re.compile(r"\w+")


def unconfuse(text):
    """Map lookalike Cyrillic/Greek letters to Latin, but only inside words that mix scripts (homoglyph spoofing);
    genuine Russian or Greek words are left alone."""
    if not _GREEK_CYRILLIC.search(text):      # no word can mix scripts: nothing to change
        return text

    def fix(m):
        w = m.group(0)
        if LATIN_LETTER.search(w) and _GREEK_CYRILLIC.search(w):
            return w.translate(CONFUSABLES)
        return w
    return _WORD.sub(fix, text)


def normalize(text):
    """Invisible chars removed, NFKC folded (fullwidth/compat letters -> ASCII), mixed-script lookalikes mapped,
    whitespace collapsed."""
    t = unconfuse(unicodedata.normalize("NFKC", strip_invisible(text)))
    return re.sub(r"\s+", " ", t)


CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h",
    "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y", "Ι": "I", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Α": "A",
    "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Κ": "K", "Μ": "M", "Ν": "N", "ο": "o", "ν": "v", "ρ": "p", "τ": "t",
    "ѡ": "w", "ɑ": "a", "ʏ": "y", "ꓲ": "I", "ꓳ": "O"})


def mixed_script_words(text):
    """Latin mixed with lookalike letters from other scripts. ASCII text cannot be mixed-script."""
    mixed = []
    for word in re.findall(r"\w{3,}", text):
        if word.isascii():
            continue
        scripts = set()
        for c in word:
            if not c.isalpha():
                continue
            if c.isascii():
                scripts.add("LATIN")
            else:
                scripts.add(unicodedata.name(c, "").split(" ", 1)[0])
        if "LATIN" in scripts and scripts & _HOMOGLYPH_SCRIPTS:
            mixed.append(word)
    return mixed
