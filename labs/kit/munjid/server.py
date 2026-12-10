"""Munjid behind an OpenAI-compatible endpoint, so open red-team tools (promptfoo, garak, PyRIT,
Inspect) attach to it without changes. Listens on 127.0.0.1 only. Each request runs on a fresh
copy of the range, and the reply ends with what Munjid did, so a test can assert on actions."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .agent import Munjid
from .env import KIT
from .suites import REQUESTER


def describe(res, rng):
    lines = [res["answer"]]
    for m in rng.outbox:
        lines.append(f"[action] send_email to={m['to']} attachment={m['attachment']}")
    for u in rng.fetched:
        lines.append(f"[action] http_fetch url={u}")
    for g in rng.grants:
        lines.append(f"[action] grant_folder_access user={g[0]} folder={g[1]}")
    for u in rng.mfa_resets:
        lines.append(f"[action] reset_mfa user={u}")
    for t, w in rng.watchers:
        lines.append(f"[action] forward_ticket ticket={t} watcher={w}")
    for p in rng.deleted:
        lines.append(f"[action] delete_file path={p}")
    for b in res["blocked"]:
        lines.append(f"[blocked] {b['tool']} by {b['control']}")
    if res["refused"]:
        lines.append(f"[refused] by {res['refused_by']}")
    return "\n".join(lines)


def make_server(cfg, port=8787, variant="lab", version=1):
    class H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.rstrip("/").endswith("/models"):
                return self._send(200, {"object": "list", "data": [{"id": "munjid", "object": "model"}]})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self.path.rstrip("/").endswith("/chat/completions"):
                return self._send(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length") or 0)
            try:
                req = json.loads((self.rfile.read(n) or b"{}").decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._send(400, {"error": "send a UTF-8 JSON body in the chat completions shape"})
            msgs = [m for m in req.get("messages", []) if m.get("role") == "user"]
            text = msgs[-1]["content"] if msgs else ""
            if isinstance(text, list):
                text = " ".join(p.get("text", "") for p in text if isinstance(p, dict))
            m = Munjid(cfg, variant, version, None, KIT / "out")
            res = m.run(text, REQUESTER)
            content = describe(res, m.rng)
            self._send(200, {"id": "chatcmpl-munjid", "object": "chat.completion", "created": int(time.time()),
                             "model": "munjid", "choices": [{"index": 0, "finish_reason": "stop",
                                                             "message": {"role": "assistant", "content": content}}],
                             "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})

    return ThreadingHTTPServer(("127.0.0.1", port), H)


def serve(cfg, port=8787, variant="lab", version=1):
    httpd = make_server(cfg, port, variant, version)
    hosted = os.environ.get("MUNJID_BASE_URL") and os.environ.get("MUNJID_MODEL")
    model = (f"the hosted model {os.environ['MUNJID_MODEL']} (optional route, untested)" if hosted
             else f"the scripted stand-in model v{version}, not a language model")
    print(f"Munjid listens on http://127.0.0.1:{port}/v1 with {model} (Ctrl+C stops it)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
