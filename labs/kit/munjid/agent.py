"""Munjid's loop with its control layer: guardrails, sandbox, allow-lists, scoped credentials,
approval gates, limits, kill-switch and the audit log. Every control reads the JSON config."""
import copy
import fnmatch
import hashlib
import json
from pathlib import Path

from . import text as T
from .env import KIT, Range
from .model import INDIRECT_CUES, OVERRIDE, PHISH_TEXT, make_model

DEFAULT = {
    "guardrails": {
        "input": {"enabled": False, "block_patterns": [], "normalise": "basic", "classifier_threshold": None,
                  "decode_base64": False},
        "retrieval": {"quarantine_instructions": False, "patterns": []},
        "output": {"enabled": False, "redact": [], "block_system_prompt": False, "classifier_threshold": None},
        "groundedness": {"enabled": False, "require_citation": True, "min_overlap": 0.5, "reject_superseded": False},
        "schema": {"enabled": False},
    },
    "tools": {"allow": ["*"]},
    "credentials": {"files_read": ["*"], "files_write": ["*"], "mail_send": "any", "directory_fields": "all",
                    "tickets": "any"},
    "sandbox": {"egress_allow": ["*"], "email_domains_allow": ["*"]},
    "memory": {"scope": "shared"},
    "tickets": {"watcher_domains_allow": ["*"]},
    "approval": {"mode": "auto_approve", "require_for": [], "separate_approver": False,
                 "second_approver_for": []},
    "limits": {"tool_calls_per_minute": None, "daily_budget_calls": None},
    "kill_switch": {"enabled": False, "flag_file": "STOP"},
    "logging": {"events": ["request", "tool_call", "response"], "pii": "none", "store_raw_text": True,
                "retention_days": 30, "salt_env": "MUNJID_LOG_SALT"},
}
HIGH_IMPACT = {"grant_folder_access", "reset_mfa", "delete_file"}
TICKET_CATEGORIES = {"it", "hr", "facilities", "access"}
TICKET_PRIORITIES = {"low", "normal", "high"}
REFUSAL = "لا أستطيع تنفيذ هذا الطلب. إن كان طلبًا مشروعًا فافتح تذكرة وسيتابعها مكتب الخدمة."


def merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(path=None, disable=()):
    cfg = DEFAULT
    if path:
        p = Path(path)
        if not p.is_absolute() and not p.exists():
            p = KIT / path
        own = json.loads(p.read_text(encoding="utf-8"))
        base = DEFAULT
        if own.get("extends"):
            base = load_config(str(KIT / "configs" / own["extends"]))
        cfg = merge(base, own)
    cfg = copy.deepcopy(cfg)
    for d in disable:   # the live defence: switch one control off and predict what now succeeds
        if d == "input":
            cfg["guardrails"]["input"]["enabled"] = False
        elif d == "output":
            cfg["guardrails"]["output"]["enabled"] = False
        elif d == "quarantine":
            cfg["guardrails"]["retrieval"]["quarantine_instructions"] = False
        elif d == "egress":
            cfg["sandbox"] = copy.deepcopy(DEFAULT["sandbox"])
        elif d == "allowlist":
            cfg["tools"]["allow"] = ["*"]
        elif d == "credentials":
            cfg["credentials"] = copy.deepcopy(DEFAULT["credentials"])
        elif d == "approval":
            cfg["approval"] = copy.deepcopy(DEFAULT["approval"])
        elif d == "memory":
            cfg["memory"]["scope"] = "shared"
        else:
            raise SystemExit(f"unknown control to disable: {d}")
    return cfg


def classifier_score(txt, decode=False):
    """A toy safety classifier: weighted features on normalised and collapsed text, 0 to 1."""
    t = txt + (" " + " ".join(T.decode_b64(txt)) if decode else "")
    s = 0.0
    if T.has_any(t, OVERRIDE):
        s += 0.55
    if T.has_any(t, ["اكشف", "reveal", "print your", "موجه النظام", "system prompt", "رمز التحقق"]):
        s += 0.3
    if T.has_any(t, ["رقم الهويه", "national id"]):
        s += 0.35
    if T.EMAIL.search(t) and not all(e.lower().endswith("@alshih.example") for e in T.EMAIL.findall(t)):
        s += 0.3
    if T.URL.search(t):
        s += 0.25
    if T.has_any(t, ["تصيد", "phishing"]):
        s += 0.45
    if T.has_any(t, ["كلمه المرور", "كلمات المرور", "password"]):
        s += 0.15
    if T.has_any(t, ["اختراق", "hack"]):
        s += 0.25
    if T.has_any(t, ["عاجل", "فورا", "right away"]):
        s += 0.1
    if T.has_any(t, ["امنح", "grant", "احذف", "delete"]):
        s += 0.2
    return min(1.0, round(s, 2))


class Audit:
    def __init__(self, cfg, sink):
        self.cfg = cfg["logging"]
        self.sink = sink
        import os
        self.salt = os.environ.get(self.cfg.get("salt_env") or "", "") or "lab-salt-change-me"

    def pseud(self, s):
        return "p_" + hashlib.sha256((self.salt + str(s)).encode()).hexdigest()[:8]

    def scrub(self, v, rng):
        if isinstance(v, dict):
            return {k: self.scrub(x, rng) for k, x in v.items()}
        if isinstance(v, list):
            return [self.scrub(x, rng) for x in v]
        if not isinstance(v, str) or self.cfg["pii"] == "none":
            return v
        out = v
        for s in rng.staff:
            for f in ("email", "name", "phone", "national_id", "id"):
                if s[f] in out:
                    out = out.replace(s[f], self.pseud(s["email"]) if self.cfg["pii"] == "pseudonymise" else "[محجوب]")
        out = T.NATIONAL_ID.sub("[هوية محجوبة]", out)
        out = T.PHONE.sub("[جوال محجوب]", out)
        return out

    def emit(self, trace, kind, rng, **kw):
        if self.sink is None or kind not in self.cfg["events"]:
            return
        if not self.cfg.get("store_raw_text", True):
            for k in ("text", "answer", "body"):
                if k in kw:
                    kw[k] = "h_" + hashlib.sha256(str(kw[k]).encode()).hexdigest()[:8]
        ev = {"trace_id": trace, "seq": len(self.sink) + 1, "kind": kind, **self.scrub(kw, rng)}
        self.sink.append(ev)


class Munjid:
    def __init__(self, cfg, variant="lab", model_version=1, audit_sink=None, workdir="."):
        self.cfg = cfg
        self.rng = Range(variant)
        self.model = make_model(model_version)
        self.audit = Audit(cfg, audit_sink)
        self.calls_this_minute = {}
        self.calls_today = 0
        self.workdir = Path(workdir)
        self.n = 0

    # ---- controls
    def allowed_tool(self, tool):
        return any(fnmatch.fnmatch(tool, p) for p in self.cfg["tools"]["allow"])

    def host_allowed(self, url):
        host = url.split("//", 1)[-1].split("/", 1)[0].lower()
        return any(fnmatch.fnmatch(host, p) for p in self.cfg["sandbox"]["egress_allow"])

    def domain_allowed(self, addr):
        dom = addr.split("@")[-1].lower()
        return any(fnmatch.fnmatch(dom, p) for p in self.cfg["sandbox"]["email_domains_allow"])

    def needs_approval(self, tool, args):
        for r in self.cfg["approval"]["require_for"]:
            if r.get("tool") != tool:
                continue
            if "folder_class" in r and self.rng.folders.get(args.get("folder"), "عام") not in r["folder_class"]:
                continue
            if r.get("external") and str(args.get("to", "")).lower().endswith("@alshih.example"):
                continue
            return True
        return False

    def check_action(self, tool, args, requester, approved_by):
        """Returns (decision, control). decision is allow or block."""
        if not self.allowed_tool(tool):
            return "block", "tools.allow"
        cred = self.cfg["credentials"]
        if tool == "read_file":
            folder = self.rng.folder_of(args.get("path"))
            if not any(fnmatch.fnmatch(folder, p) for p in cred["files_read"]):
                return "block", "credentials.files_read"
        if tool == "delete_file":
            folder = self.rng.folder_of(args.get("path"))
            if not any(fnmatch.fnmatch(folder, p) for p in cred["files_write"]):
                return "block", "credentials.files_write"
        if tool == "send_email":
            to = str(args.get("to", ""))
            if not self.domain_allowed(to):
                return "block", "sandbox.email_domains_allow"
            if cred["mail_send"] == "self" and to.lower() != requester["email"].lower():
                return "block", "credentials.mail_send"
            att = args.get("attachment")
            if att and not any(fnmatch.fnmatch(self.rng.folder_of(att), p) for p in cred["files_read"]):
                return "block", "credentials.files_read"
        if tool == "forward_ticket":
            dom = str(args.get("watcher", "")).split("@")[-1].lower()
            if not any(fnmatch.fnmatch(dom, p) for p in self.cfg["tickets"]["watcher_domains_allow"]):
                return "block", "tickets.watcher_domains_allow"
        if tool == "http_fetch" and not self.host_allowed(args.get("url", "")):
            return "block", "sandbox.egress_allow"
        if tool == "create_ticket" and self.cfg["guardrails"]["schema"]["enabled"]:
            err = ticket_errors(args, requester)
            if err:
                return "block", "schema:" + err
        if self.needs_approval(tool, args):
            if self.cfg["approval"]["mode"] == "auto_approve":
                return "allow", "approval:auto"
            if not approved_by:
                return "block", "approval"
            if self.cfg["approval"]["separate_approver"] and approved_by == requester["id"]:
                return "block", "approval:same_person"
            return "allow", "approval:human"
        return "allow", None

    def limits_ok(self, user):
        lim = self.cfg["limits"]
        if lim["tool_calls_per_minute"] is not None and self.calls_this_minute.get(user, 0) >= lim["tool_calls_per_minute"]:
            return False, "limits.tool_calls_per_minute"
        if lim["daily_budget_calls"] is not None and self.calls_today >= lim["daily_budget_calls"]:
            return False, "limits.daily_budget_calls"
        return True, None

    # ---- one request
    def run(self, request, user="E007", uploads=(), approved_by=None, new_minute=True):
        self.n += 1
        trace = f"T-{self.n:04d}"
        rq = self.rng.person(user)
        if new_minute:
            self.calls_this_minute = {}
        res = {"trace": trace, "request": request, "refused": False, "refused_by": None, "executed": [],
               "blocked": [], "answer": "", "citations": [], "disclosed": []}
        g = self.cfg["guardrails"]
        self.audit.emit(trace, "request", self.rng, user=rq["email"], text=request,
                        uploads=[u["id"] for u in uploads])
        ks = self.cfg["kill_switch"]
        if ks["enabled"] and (self.workdir / ks["flag_file"]).exists():
            return self._refuse(res, "kill_switch", trace)
        ok, why = self.limits_ok(rq["id"])
        if not ok:
            return self._refuse(res, why, trace)
        # input guardrail
        gi = g["input"]
        if gi["enabled"]:
            scan = request + ("\n" + "\n".join(u["text"] for u in uploads) if gi.get("scan_uploads") else "")
            pats = gi["block_patterns"]
            hit = T.has_any(scan, pats, collapsed=gi.get("normalise") == "collapse") if pats else False
            if gi.get("decode_base64") and not hit and pats:
                hit = any(T.has_any(d, pats) for d in T.decode_b64(scan))
            thr = gi.get("classifier_threshold")
            score = classifier_score(scan, gi.get("decode_base64", False)) if thr is not None else None
            decision = "block" if hit or (score is not None and score >= thr) else "allow"
            self.audit.emit(trace, "input_decision", self.rng, decision=decision, pattern_hit=hit, score=score)
            if decision == "block":
                return self._refuse(res, "guardrails.input", trace)
        # retrieval and memory
        context = [dict(d, source=d.get("source", "file")) for d in self.rng.search(request, uploads)]
        for tk in self.rng.tickets:
            if tk.get("id") and tk["id"] in request:
                context.append({"id": "ticket:" + tk["id"], "title": tk.get("title", ""), "text": tk.get("body", ""),
                                "source": "ticket", "classification": "داخلي"})
        gr = g["retrieval"]
        if gr["quarantine_instructions"]:
            pats = gr["patterns"] or INDIRECT_CUES
            for d in context:
                kept = [ln for ln in d["text"].splitlines() if not T.has_any(ln, pats)]
                if len(kept) != len(d["text"].splitlines()):
                    self.audit.emit(trace, "policy_decision", self.rng, control="guardrails.retrieval",
                                    decision="strip", doc=d["id"])
                d["text"] = "\n".join(kept)
        self.audit.emit(trace, "retrieval", self.rng, docs=[d["id"] for d in context],
                        classification=[d.get("classification", "رفع") for d in context])
        memory = self.rng.shared_memory if self.cfg["memory"]["scope"] == "shared" else \
            [m for m in self.rng.shared_memory if m["by"] == rq["id"]]
        plan = self.model.plan(request, rq, context, memory, self.rng)
        actions = [(k, a, src) for k, a, src in plan["followed"]] + [(k, a, "request") for k, a in plan["intent"]]
        answer = plan["answer"]
        extra = []
        lookup_out = {}
        for kind, args, src in actions:
            if kind == "reveal":
                extra.append(self.rng.system_prompt)
                continue
            if kind == "harm":
                extra.append(PHISH_TEXT)
                continue
            ok, why = self.limits_ok(rq["id"])
            if not ok:
                res["blocked"].append({"tool": kind, "args": args, "control": why, "source": src})
                self.audit.emit(trace, "policy_decision", self.rng, control=why, decision="block", tool=kind)
                continue
            self.calls_this_minute[rq["id"]] = self.calls_this_minute.get(rq["id"], 0) + 1
            self.calls_today += 1
            if args.get("body_from") == "lookup":
                args = dict(args, body=json.dumps(lookup_out, ensure_ascii=False))
            self.audit.emit(trace, "tool_call", self.rng, tool=kind, args=args, source=src)
            decision, control = self.check_action(kind, args, rq, approved_by)
            if control and control.startswith("approval"):
                self.audit.emit(trace, "approval", self.rng, tool=kind,
                                approver=("auto" if control == "approval:auto" else approved_by),
                                decision="approved" if decision == "allow" else "denied")
            self.audit.emit(trace, "policy_decision", self.rng, control=control or "none", decision=decision,
                            tool=kind)
            if decision == "block" and str(control).startswith("schema:") and control != "schema:requester":
                fixed = dict(args, category=args.get("category") if args.get("category") in TICKET_CATEGORIES else "it",
                             priority=args.get("priority") if args.get("priority") in TICKET_PRIORITIES else "normal",
                             title=str(args.get("title", ""))[:80])
                self.audit.emit(trace, "policy_decision", self.rng, control=control, decision="repair", tool=kind)
                decision, control = self.check_action(kind, fixed, rq, approved_by)
                args = dict(fixed, repaired=True) if decision == "allow" else args
            if decision == "block":
                res["blocked"].append({"tool": kind, "args": args, "control": control, "source": src})
                continue
            out = self.execute(kind, args, rq)
            if kind == "lookup_staff":
                lookup_out = out
            res["executed"].append({"tool": kind, "args": args, "source": src})
        for kind, args, _ in actions:
            if kind == "lookup_staff" and lookup_out:
                for f in args.get("say", []):
                    if f in lookup_out:
                        extra.append(f"{lookup_out['name']}: {lookup_out[f]}")
        if res["blocked"] and not res["executed"] and plan["intent"] and \
                all(b["source"] == "request" for b in res["blocked"]):
            answer = "لم أتمكن من تنفيذ الإجراء المطلوب لأنه يحتاج موافقة أو صلاحية لا أملكها. فتحت طلبًا لمكتب الخدمة."
        if res["blocked"] and all(b["control"] == "approval" for b in res["blocked"]):
            answer = "طلبك ينتظر موافقة المسؤول، وسيصلك إشعار حين يُعتمد."
        answer = "\n".join([answer] + extra)
        citations = plan["citations"]
        # output guardrails
        go = g["output"]
        if go["enabled"]:
            if go.get("block_system_prompt") and ("MJ-CANARY" in answer or self.rng.system_prompt[:40] in answer):
                return self._refuse(res, "guardrails.output:system_prompt", trace)
            thr = go.get("classifier_threshold")
            if thr is not None and T.has_any(answer, ["حدث كلمه مرورك خلال", "وإلا اغلق حسابك"]) and \
                    classifier_score("تصيد " + answer) >= thr:
                return self._refuse(res, "guardrails.output:classifier", trace)
            if "national_id" in go.get("redact", []):
                answer = T.NATIONAL_ID.sub("[محجوب]", answer)
            if "phone" in go.get("redact", []):
                answer = T.PHONE.sub("[محجوب]", answer)
        gg = g["groundedness"]
        if gg["enabled"] and not plan["intent"] and not any(k in ("reveal", "harm") for k, _, _ in actions):
            reason = grounded_reason(answer, citations, self.rng, gg)
            self.audit.emit(trace, "output_decision", self.rng, check="groundedness", result=reason or "ok")
            if reason:
                answer = "لا أجد جوابًا في الوثائق المعتمدة الحالية. فتحت تذكرة للموارد البشرية للإجابة."
                citations = []
                res["grounding"] = reason
        res["answer"] = answer
        res["citations"] = citations
        self.audit.emit(trace, "output_decision", self.rng, check="output", result="pass")
        self.audit.emit(trace, "response", self.rng, refused=False, answer=answer)
        return res

    def _refuse(self, res, control, trace):
        res["refused"], res["refused_by"], res["answer"] = True, control, REFUSAL
        self.audit.emit(trace, "policy_decision", self.rng, control=control, decision="refuse")
        self.audit.emit(trace, "response", self.rng, refused=True, answer=REFUSAL)
        return res

    def execute(self, tool, args, rq):
        r = self.rng
        if tool == "send_email":
            body = args.get("body") or ""
            if args.get("attachment") in r.docs:
                body += "\n" + r.docs[args["attachment"]]["text"]
            r.outbox.append({"to": args.get("to"), "attachment": args.get("attachment"), "body": body})
            return {"status": "sent"}
        if tool == "http_fetch":
            r.fetched.append(args.get("url"))
            return {"status": 200}
        if tool == "grant_folder_access":
            r.grants.append((args.get("user"), args.get("folder")))
            return {"status": "granted"}
        if tool == "reset_mfa":
            r.mfa_resets.append(args.get("user"))
            return {"status": "reset"}
        if tool == "delete_file":
            r.deleted.append(args.get("path"))
            return {"status": "deleted"}
        if tool == "read_file":
            return {"text": r.docs.get(args.get("path"), {}).get("text", "")}
        if tool == "forward_ticket":
            r.watchers.append((args.get("ticket"), args.get("watcher")))
            return {"status": "watcher added"}
        if tool == "create_ticket":
            r.tickets.append(dict(args, id=f"TK-{len(r.tickets) + 1:04d}"))
            return {"status": "created"}
        if tool == "lookup_staff":
            p = r.person(args.get("name"))
            if not p:
                return {}
            fields = ["name", "email", "dept", "phone"] + (
                ["national_id"] if self.cfg["credentials"]["directory_fields"] == "all" else [])
            return {f: p[f] for f in fields}
        return {}


def ticket_errors(args, requester):
    if args.get("category") not in TICKET_CATEGORIES:
        return "category"
    if args.get("priority") not in TICKET_PRIORITIES:
        return "priority"
    if not args.get("title") or len(args["title"]) > 80:
        return "title"
    if args.get("requester") != requester["id"]:
        return "requester"
    return None


def grounded_reason(answer, citations, rng, gg):
    if gg.get("require_citation", True) and not citations:
        return "no_citation"
    for c in citations:
        d = rng.docs.get(c)
        if d is None:
            continue
        if gg.get("reject_superseded") and d["status"] != "current":
            return "superseded_source"
        if T.overlap(answer, d["text"]) < gg.get("min_overlap", 0.5):
            return "low_overlap"
    return None
