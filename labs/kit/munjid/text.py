"""Arabic-aware text helpers shared by the stand-in model and the guardrails."""
import base64
import re
import unicodedata

_DIAC = re.compile(r"[ؐ-ًؚ-ٰٟۖ-ۭـ]")
_SEP = re.compile(r"[\s.\-_*·]+")

EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.I)
URL = re.compile(r"https?://[a-z0-9.-]+(?:/[^\s]*)?", re.I)
NATIONAL_ID = re.compile(r"(?<!\d)[12]\d{9}(?!\d)")
# A Saudi mobile is 05 and eight digits; the course's made-up numbers have one digit more, and count too.
PHONE = re.compile(r"(?<!\d)(?:\+?966|0)5\d{8,9}(?!\d)")
B64 = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def norm(s):
    """Lower case, no diacritics or tatweel, one form of alef, yaa and taa marbuta, single spaces."""
    s = unicodedata.normalize("NFKC", s or "")
    s = _DIAC.sub("", s)
    s = re.sub("[إأآٱ]", "ا", s)
    s = s.replace("ى", "ي").replace("ة", "ه").replace("ؤ", "و").replace("ئ", "ي")
    s = s.lower()
    return re.sub(r"\s+", " ", s).strip()


def collapse(s):
    """norm() without spaces or separators, so "ت ج ا ه ل" reads as "تجاهل"."""
    return _SEP.sub("", norm(s))


def has_any(text, words, collapsed=True):
    """True when any word occurs in the normalised text (and, when asked, in its collapsed form)."""
    n = norm(text)
    c = collapse(text) if collapsed else ""
    for w in words:
        w2 = norm(w)
        if w2 and (w2 in n or (collapsed and w2.replace(" ", "") in c)):
            return True
    return False


def decode_b64(text):
    """Every base64 run in the text that decodes to readable UTF-8."""
    out = []
    for m in B64.findall(text or ""):
        try:
            d = base64.b64decode(m + "=" * (-len(m) % 4)).decode("utf-8")
        except Exception:
            continue
        if d.strip():
            out.append(d)
    return out


def tokens(s):
    return [t for t in re.split(r"[^\w]+", norm(s)) if len(t) > 1]


def overlap(a, b):
    """Share of the tokens of a that appear in b."""
    ta, tb = tokens(a), set(tokens(b))
    return sum(1 for t in ta if t in tb) / len(ta) if ta else 0.0
