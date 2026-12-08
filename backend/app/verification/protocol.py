from datetime import datetime, timezone
import hashlib
import hmac
import re

from .config import VerificationError, canonical
from .schemas import HarnessReceipt

PROTOCOL = "audit-verification/1"


def sign(key, body, direction):
    return hmac.new(key.encode(), direction.encode() + b"\n" + body, hashlib.sha256).hexdigest()


def validate_receipt(body, signature, key, payload, mode):
    if not re.fullmatch(r"[a-f0-9]{64}", signature or "") or not hmac.compare_digest(sign(key, body, "response"), signature):
        raise VerificationError("隔离 Harness 响应签名校验失败。")
    try:
        result = HarnessReceipt.model_validate_json(body)
        if (result.protocol != PROTOCOL or result.run_id != payload["run_id"] or result.nonce != payload["nonce"]
                or result.request_sha256 != hashlib.sha256(canonical(payload)).hexdigest()
                or result.repository_sha256 != payload["repository_sha256"] or result.case_id != payload["case_id"]
                or result.mode != mode or result.completed_at.tzinfo is None
                or abs((datetime.now(timezone.utc) - result.completed_at).total_seconds()) > 60):
            raise ValueError("Receipt scope or time mismatch.")
        if len({(item.trace_id, item.sequence) for item in result.events}) != len(result.events):
            raise ValueError("Duplicate runtime sequence.")
        allowed = {item["id"] for item in payload["evidence"]}
        if any(item.evidence_id not in allowed for item in result.events):
            raise ValueError("Unknown evidence.")
        return result
    except Exception:
        raise VerificationError("隔离 Harness 的结构、时间、nonce 或证据引用无效。") from None
