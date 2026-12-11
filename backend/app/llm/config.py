import os
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, SecretStr, model_validator
from typing import Literal


class LLMSettings(BaseModel):
    provider: Literal["mock", "openai"] = "mock"
    base_url: str = ""
    api_key: SecretStr = SecretStr("")
    model: str = ""
    timeout: int = Field(default=30, ge=1, le=60)
    read_timeout: int | None = Field(default=None, ge=1, le=600)
    max_output_tokens: int = Field(default=3000, ge=256, le=8000)
    json_mode: bool = False
    ca_bundle: str | None = None

    @model_validator(mode="after")
    def validate_endpoint(self):
        if self.provider == "openai":
            parts = urlsplit(self.base_url)
            if (parts.scheme not in {"http", "https"} or not parts.hostname
                    or parts.username or parts.password or parts.query or parts.fragment
                    or not self.model.strip() or len(self.model) > 200):
                raise ValueError("Configure a valid OpenAI base URL and model.")
            if any(ord(char) < 32 for char in self.base_url + self.model):
                raise ValueError("Invalid model configuration.")
        return self


def settings():
    return LLMSettings(
        provider=os.getenv("AUDIT_LLM_PROVIDER", "mock"),
        base_url=os.getenv("AUDIT_LLM_BASE_URL", ""),
        api_key=os.getenv("AUDIT_LLM_API_KEY", ""),
        model=os.getenv("AUDIT_LLM_MODEL", ""),
        timeout=os.getenv("AUDIT_LLM_TIMEOUT", "30"),
        read_timeout=os.getenv("AUDIT_LLM_READ_TIMEOUT") or None,
        max_output_tokens=os.getenv("AUDIT_LLM_MAX_OUTPUT_TOKENS", "3000"),
        json_mode=os.getenv("AUDIT_LLM_JSON_MODE", "false").lower() == "true",
        ca_bundle=os.getenv("AUDIT_LLM_CA_BUNDLE") or None,
    )
