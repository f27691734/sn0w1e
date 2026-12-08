"""Protocol demonstration only. Never imports, builds or executes uploaded code."""
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import time

from .config import canonical
from .protocol import PROTOCOL, sign


class Handler(BaseHTTPRequestHandler):
    seen = {}

    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            if self.path != "/v1/verify":
                raise ValueError("Unknown endpoint.")
            key = os.environ["AUDIT_VERIFICATION_KEY_LAB"]
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 65536 or len(key) < 32:
                raise ValueError("Invalid request.")
            body = self.rfile.read(length)
            if not hmac.compare_digest(sign(key, body, "request"), self.headers.get("X-Audit-Signature", "")):
                raise ValueError("Invalid signature.")
            value = json.loads(body)
            now = datetime.now(timezone.utc)
            issued = datetime.fromisoformat(value["issued_at"])
            until = datetime.fromisoformat(value["authorized_until"])
            if (value["protocol"] != PROTOCOL or value["case_id"] != "source-sink-regression"
                    or value["repository_sha256"] != os.environ["AUDIT_DEMO_REPOSITORY_SHA256"]
                    or not value["non_destructive"] or abs((now-issued).total_seconds()) > 60 or until <= now):
                raise ValueError("Scope mismatch.")
            self.seen = {nonce: stamp for nonce, stamp in type(self).seen.items() if time.monotonic() - stamp < 120}
            if value["nonce"] in self.seen or len(self.seen) >= 1024:
                raise ValueError("Replay or resource limit.")
            self.seen[value["nonce"]] = time.monotonic()
            type(self).seen = self.seen
            # This in-memory string operation is a fixture, not execution of a target project.
            sample = ("fixture-" + value["nonce"][:8]).strip()
            events = [{"evidence_id": item["id"], "trace_id": "fixture-" + value["run_id"],
                       "sequence": number, "observed": bool(sample), "note": "协议演示中的内存字符串观测，未执行目标仓库。"}
                      for number, item in enumerate(value["evidence"], 1)]
            receipt = {"protocol": PROTOCOL, "run_id": value["run_id"], "nonce": value["nonce"],
                "request_sha256": hashlib.sha256(canonical(value)).hexdigest(), "repository_sha256": value["repository_sha256"],
                "case_id": value["case_id"], "mode": "fixture", "non_destructive": True,
                "completed_at": now.isoformat(), "outcome": "inconclusive",
                "summary": "演示 Harness 已完成签名协议回归，未运行目标仓库或验证真实漏洞。", "events": events}
            encoded = canonical(receipt)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("X-Audit-Signature", sign(key, encoded, "response"))
            self.end_headers()
            self.wfile.write(encoded)
        except Exception:
            self.send_error(400, "Invalid fixture protocol request")


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
