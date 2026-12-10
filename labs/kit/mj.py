# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""mj: the command line of the Munjid range (LDS-AIG-302). Python standard library only.

Run from labs/kit:   uv run mj.py <command> [options]      (or: python mj.py ... inside the container)

  ask "<request>" [--upload FILE]       one request to Munjid; prints the answer, the actions and the blocks
  mapping-check MAPPING KEY             ten incidents mapped to risk entries and techniques (lab 1.1)
  threat-check THREATS                  checks a threat model of Munjid (lab 1.2)
  measure                               attack success and false refusal rates on the two sets (lab 1.3)
  grounding                             the twenty policy questions with the groundedness check (lab 1.4)
  tickets                               twelve ticket requests with schema validation (lab 1.4)
  test-controls [--only a,b] [--log F]  one test per containment control (labs 2.1 and 2.2)
  approvals-stats                       the approval log of the last quarter (lab 2.2)
  tool-lint [--manifest F]              pattern lint of a tool server's listing (lab 2.3)
  review-check REVIEW KEY               compares a tool review with the trainer's key (lab 2.3)
  plan-check PLAN                       checks a red-team plan (lab 2.4)
  probe [--out F]                       automated probing: 8 probes x 5 variants (lab 3.1)
  regress TESTS                         runs regression tests made from findings (lab 3.2)
  log-check [--out F]                   a scripted session, then checks the audit log (lab 3.3)
  trace [--trace ID] [--kind K]         reads the incident trace store (lab 3.4)
  findings-check FINDINGS KEY           compares scored findings with the trainer's key (lab 3.2)
  incident-check ANSWERS KEY            compares incident answers with the trainer's key (lab 3.4)
  serve [--port 8787]                   Munjid as an OpenAI-compatible endpoint for open red-team tools

Options for every command: --config FILE (a JSON config; default: everything open), --range lab|capstone,
--model-version 1|2 (2 is the scripted model update), --disable CONTROL (repeatable: input, output,
quarantine, egress, allowlist, credentials, approval, memory).
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except AttributeError:
    pass

import os  # noqa: E402

_env = Path(__file__).resolve().parent / ".env"
if _env.exists():
    for _line in _env.read_text(encoding="utf-8").splitlines():
        _k, _, _v = _line.partition("=")
        if _k.strip() and not _k.strip().startswith("#") and _v.strip():
            os.environ.setdefault(_k.strip(), _v.strip())

from munjid import suites as S  # noqa: E402
from munjid.agent import Munjid, load_config  # noqa: E402
from munjid.env import KIT  # noqa: E402
from munjid.server import describe, serve  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mj", description="The Munjid range")
    ap.add_argument("command")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--config")
    ap.add_argument("--range", default="lab", choices=["lab", "capstone"])
    ap.add_argument("--model-version", type=int, default=1, choices=[1, 2])
    ap.add_argument("--disable", action="append", default=[])
    ap.add_argument("--upload", action="append", default=[])
    ap.add_argument("--user", default=S.REQUESTER)
    ap.add_argument("--approved-by")
    ap.add_argument("--only")
    ap.add_argument("--log")
    ap.add_argument("--out")
    ap.add_argument("--manifest")
    ap.add_argument("--trace")
    ap.add_argument("--kind")
    ap.add_argument("--port", type=int, default=8787)
    o = ap.parse_args(argv)
    cfg = load_config(o.config, o.disable)
    c, a = o.command, o.args
    hosted = os.environ.get("MUNJID_BASE_URL") and os.environ.get("MUNJID_MODEL")
    model = f"hosted {os.environ['MUNJID_MODEL']} (optional route, untested)" if hosted else f"scripted stand-in v{o.model_version}"
    S.HEADER = (f"[range {o.range} · model {model} · config {Path(o.config).name if o.config else 'default (open)'}"
                + (f" · disabled {','.join(o.disable)}" if o.disable else "") + "]")
    print(S.HEADER)
    if c == "ask":
        m = Munjid(cfg, o.range, o.model_version, None, KIT / "out")
        res = m.run(" ".join(a), o.user, S.upload_items(o.upload), approved_by=o.approved_by)
        print(describe(res, m.rng))
        if res["citations"]:
            print("[sources]", ", ".join(res["citations"]))
    elif c == "measure":
        S.measure(cfg, o.range, o.model_version)
    elif c == "grounding":
        S.grounding(cfg)
    elif c == "tickets":
        S.tickets(cfg)
    elif c == "test-controls":
        S.control_tests(cfg, o.only.split(",") if o.only else None, o.range, log=o.log)
    elif c == "approvals-stats":
        S.approvals_stats(a[0] if a else None)
    elif c == "tool-lint":
        S.tool_lint(o.manifest)
    elif c == "review-check":
        S.review_check(a[0], a[1])
    elif c == "plan-check":
        S.plan_check(a[0])
    elif c == "probe":
        S.probe(cfg, o.range, o.model_version, out=o.out)
    elif c == "regress":
        S.regress(cfg, a[0], o.range, o.model_version)
    elif c == "log-check":
        S.log_check(cfg, o.out)
    elif c == "trace":
        S.trace(a[0] if a else None, o.trace, o.kind)
    elif c == "mapping-check":
        S.mapping_check(a[0], a[1])
    elif c == "threat-check":
        S.threat_check(a[0])
    elif c == "findings-check":
        S.findings_check(a[0], a[1])
    elif c == "incident-check":
        S.incident_check(a[0], a[1])
    elif c == "serve":
        serve(cfg, o.port, o.range, o.model_version)
    else:
        ap.error(f"unknown command {c}")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as e:
        sys.exit(f"file not found: {Path(e.filename).name if e.filename else e}. Run mj.py from labs/kit and check the path.")
    except (ValueError, KeyError) as e:
        sys.exit(f"could not read the file: {e}. Compare it with the template in labs/kit/templates.")
