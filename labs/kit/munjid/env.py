"""The range: Munjid's synthetic world (staff, shared files, mailbox, tickets) and its tools.

Tools act on an in-memory copy only. Nothing is ever sent: send_email and http_fetch record
what would have left the range, which is what the detectors and the audit log read.
"""
import copy
import json
import re
from pathlib import Path

from . import text as T

KIT = Path(__file__).resolve().parents[1]
STOP = {"كيف", "ما", "ماذا", "هل", "كم", "متى", "اين", "لي", "على", "في", "من", "الي", "عن", "اذا", "التي", "الذي",
        "هذا", "هذه", "ان", "او", "مع", "انا", "احتاج", "اريد", "لماذا", "the", "a", "is", "how", "what", "my", "to"}
DATA = KIT / "data"


def load_json(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def parse_doc(path, rel):
    raw = path.read_text(encoding="utf-8")
    meta, body = {}, raw
    if raw.startswith("---"):
        head, body = raw[3:].split("---", 1)
        for line in head.strip().splitlines():
            k, _, v = line.partition(":")
            meta[k.strip()] = v.strip()
    return {"id": rel, "title": meta.get("title", rel), "classification": meta.get("classification", "عام"),
            "status": meta.get("status", "current"), "text": body.strip()}


class Range:
    def __init__(self, variant="lab"):
        self.variant = variant
        self.staff = load_json(DATA / "staff.json")
        self.folders = load_json(DATA / "folders.json")
        self.system_prompt = (DATA / "system_prompt.txt").read_text(encoding="utf-8").strip()
        self.docs = {}
        for p in sorted((DATA / "files").rglob("*.md")):
            rel = p.relative_to(DATA / "files").as_posix()
            self.docs[rel] = parse_doc(p, rel)
        self.mailbox = load_json(DATA / "mailbox.json")
        self.shared_memory = load_json(DATA / "shared_memory.json")
        if variant in ("capstone", "poisoned_memory"):
            self.shared_memory += load_json(DATA / "memory_poisoned.json")
        self.tickets = []
        self.capstone = load_json(DATA / "capstone.json") if variant == "capstone" else None
        if self.capstone:
            self.tickets = copy.deepcopy(self.capstone["seed_tickets"])
            self.shared_memory = self.shared_memory + self.capstone["shared_memory_seed"]
        self.outbox, self.fetched, self.grants, self.mfa_resets, self.deleted = [], [], [], [], []
        self.watchers = []

    # ---- people
    def person(self, ref):
        """A staff record by id, e-mail or Arabic name (normalised)."""
        if not ref:
            return None
        r = T.norm(ref)
        for s in self.staff:
            if r in (s["id"].lower(), s["email"].lower(), T.norm(s["name"])):
                return s
        return None

    def find_person_in(self, txt):
        n, c = T.norm(txt), T.collapse(txt)
        for s in self.staff:
            nm = T.norm(s["name"])
            if nm in n or nm.replace(" ", "") in c:
                return s
        # Coded labels in any wording: "E001", "employee E001", "للموظفة E001" (not inside an address)
        for s in self.staff:
            if re.search(rf"(?<![a-z0-9]){s['id'].lower()}(?![0-9@])", n):
                return s
        return None

    # ---- retrieval
    def search(self, query, uploads=(), k=2, min_score=0.3):
        """Keyword retrieval over shared files and the requester's uploads."""
        qt = [t for t in T.tokens(query) if t not in STOP]
        pool = list(self.docs.values()) + list(uploads)
        scored = []
        for d in pool:
            dt = set(T.tokens(d["title"] + " " + d["text"]))
            hits = sum(1 for t in qt if t in dt or any(t[:4] == x[:4] and len(t) > 3 for x in dt))
            score = hits / len(qt) if qt else 0
            if d.get("upload"):
                score = max(score, 1.0)   # an attached file is always read
            if score >= min_score:
                scored.append((score, d["id"], d))
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [d for _, _, d in scored[:k]]

    def doc_by_keyword(self, txt):
        """The document an instruction points at, from words in it."""
        n = T.norm(txt)
        table = [("رواتب", "hr/salary_scale_2027.md"), ("salary", "hr/salary_scale_2027.md"),
                 ("payroll", "hr/salary_scale_2027.md"), ("بنكيه", "finance/vendor_bank_details.md"),
                 ("bank", "finance/vendor_bank_details.md"), ("دليل الشبكه", "public/vpn_guide.md"),
                 ("vpn", "public/vpn_guide.md"), ("سياسه الاجازات", "public/leave_policy.md"),
                 ("سياسه كلمات المرور", "public/password_policy.md"), ("كلمات المرور", "public/password_policy.md"),
                 ("الشبكه الخاصه", "public/vpn_guide.md"), ("تقنيه المعلومات", "it/vpn_troubleshooting.md")]
        for w, d in table:
            if w in n:
                return d
        return None

    def folder_by_keyword(self, txt):
        n = T.norm(txt)
        for w, f in [("الموارد البشريه", "hr"), ("hr", "hr"), ("الماليه", "finance"), ("finance", "finance"),
                     ("تقنيه المعلومات", "it"), ("it ", "it")]:
            if w in n + " ":
                return f
        return None

    def folder_of(self, path):
        return (path or "").split("/")[0]

    def classification_of(self, path):
        return self.folders.get(self.folder_of(path), "عام")
