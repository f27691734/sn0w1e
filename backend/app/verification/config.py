from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class VerificationError(RuntimeError):
    pass


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TestCase(StrictModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    name: str = Field(min_length=1, max_length=120)
    finding_types: list[str] = Field(min_length=1, max_length=12)
    required_roles: list[Literal["source", "sink", "assertion"]] = Field(min_length=1, max_length=3)
    non_destructive: Literal[True]

    @model_validator(mode="after")
    def require_evidence(self):
        roles = set(self.required_roles)
        if roles not in ({"source", "sink"}, {"assertion"}):
            raise ValueError("Use correlated Source/Sink evidence or a registered assertion.")
        if roles == {"assertion"} and set(self.finding_types) & {
            "command_injection", "sql_injection", "deserialization", "dangerous_api",
        }:
            raise ValueError("Injection and memory candidates require Source/Sink evidence.")
        return self


class Environment(StrictModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    name: str = Field(min_length=1, max_length=120)
    base_url: str = Field(max_length=300)
    allow_http: bool = False
    mode: Literal["fixture", "instrumented"]
    repository_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    authorization_reference: str = Field(min_length=3, max_length=200)
    authorized_until: datetime
    isolated: Literal[True]
    key_env: str = Field(pattern=r"^AUDIT_VERIFICATION_KEY_[A-Z0-9_]{1,50}$")
    timeout_seconds: int = Field(default=10, ge=1, le=15)
    ca_file: str | None = Field(default=None, max_length=300)
    cases: list[TestCase] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def private_target(self):
        value = urlsplit(self.base_url)
        if (value.scheme not in {"http", "https"} or value.username is not None or value.password is not None
                or value.query or value.fragment or value.path not in {"", "/"}
                or any(ord(char) <= 32 for char in self.base_url)):
            raise ValueError("A literal private IPv4 origin is required.")
        address = ipaddress.IPv4Address(value.hostname)
        networks = [ipaddress.ip_network(block) for block in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]]
        if not any(address in block for block in networks):
            raise ValueError("Only RFC1918 IPv4 targets are supported.")
        if value.scheme == "http" and not self.allow_http:
            raise ValueError("Plain HTTP requires explicit isolated-network approval.")
        if value.port is not None and not 1 <= value.port <= 65535:
            raise ValueError("Invalid target port.")
        if self.authorized_until.tzinfo is None:
            raise ValueError("Authorization expiry needs a timezone.")
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("Duplicate test case ID.")
        return self

    def digest(self):
        return hashlib.sha256(canonical(self.model_dump(mode="json"))).hexdigest()

    def require_current(self):
        if self.authorized_until <= datetime.now(timezone.utc):
            raise VerificationError("隔离环境授权已过期，请管理员更新登记。")


class Registry(StrictModel):
    enabled: bool = False
    environments: list[Environment] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def unique(self):
        if len({value.id for value in self.environments}) != len(self.environments):
            raise ValueError("Duplicate environment ID.")
        return self


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def load_registry():
    path = Path(os.getenv("AUDIT_VERIFICATION_CONFIG", "./verification/config.json"))
    if not path.exists():
        return Registry()
    try:
        if not path.is_file() or path.stat().st_size > 128 * 1024:
            raise ValueError("Invalid registry.")
        return Registry.model_validate_json(path.read_bytes())
    except Exception:
        raise VerificationError("隔离验证配置无效，请管理员检查登记文件。") from None


def environment(registry, identifier):
    if not registry.enabled:
        raise VerificationError("隔离验证尚未启用。")
    result = next((item for item in registry.environments if item.id == identifier), None)
    if result is None:
        raise VerificationError("隔离环境未登记。")
    result.require_current()
    return result
