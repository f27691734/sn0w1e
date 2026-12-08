import os
import ssl
import time
from typing import Protocol

import httpx

from .config import VerificationError, canonical
from .protocol import sign, validate_receipt

MAX_RESPONSE_BYTES = 64 * 1024


class VerificationAdapter(Protocol):
    def verify(self, environment, payload): ...


class SignedHarnessAdapter:
    def __init__(self, transport=None):
        self.transport = transport

    def verify(self, environment, payload):
        key = os.getenv(environment.key_env, "")
        if not 32 <= len(key) <= 256:
            raise VerificationError("Verification Worker 尚未配置有效的 Harness 签名密钥。")
        body = canonical(payload)
        if len(body) > MAX_RESPONSE_BYTES:
            raise VerificationError("验证请求超过资源限制。")
        try:
            verify = ssl.create_default_context(cafile=environment.ca_file) if environment.ca_file else True
            started = time.monotonic()
            with httpx.Client(timeout=environment.timeout_seconds, trust_env=False, follow_redirects=False,
                              verify=verify, transport=self.transport) as client:
                with client.stream("POST", environment.base_url.rstrip("/") + "/v1/verify", content=body, headers={
                    "Content-Type": "application/json", "Accept-Encoding": "identity",
                    "X-Audit-Signature": sign(key, body, "request"),
                }) as response:
                    if response.status_code != 200:
                        raise VerificationError(f"隔离 Harness 返回 HTTP {response.status_code}，请求未重试。")
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise VerificationError("Harness 响应不能使用压缩编码。")
                    result = bytearray()
                    for chunk in response.iter_bytes():
                        result.extend(chunk)
                        if len(result) > MAX_RESPONSE_BYTES or time.monotonic() - started > environment.timeout_seconds:
                            raise VerificationError("隔离 Harness 响应超过大小或时间预算。")
                    receipt = validate_receipt(bytes(result), response.headers.get("x-audit-signature"), key, payload, environment.mode)
                    return receipt, bytes(result)
        except VerificationError:
            raise
        except Exception:
            # Remote bodies, URLs, keys and low-level exception representations stay private.
            raise VerificationError("隔离 Harness 请求失败，请检查批准的目标、证书和 Worker 网络。") from None
