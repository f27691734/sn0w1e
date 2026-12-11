import httpx
import pytest
from app.llm.adapter import LLMError,OpenAIAdapter
from app.llm.config import LLMSettings

@pytest.mark.parametrize("response", [
    httpx.Response(401, text="private upstream error"),
    httpx.Response(302, headers={"Location": "https://other.invalid"}),
    httpx.Response(200, json={"choices": [{"finish_reason": "length", "message": {"content": "truncated"}}]}),
    httpx.Response(200, text="invalid json"),
])
def test_adapter_rejects_errors_redirects_and_truncated_output(response):
    config = LLMSettings(provider="openai", base_url="https://model.invalid/v1", model="test", api_key="secret-key")
    adapter = OpenAIAdapter(config, httpx.MockTransport(lambda _: response))
    with pytest.raises(LLMError) as error:
        adapter.complete([], [])
    assert "secret-key" not in str(error.value) and "private upstream" not in str(error.value)


@pytest.mark.parametrize("url", ["file:///tmp/x", "https://user:password@model/v1", "https://model/v1?key=secret"])
def test_adapter_configuration_rejects_unsafe_url_formats(url):
    with pytest.raises(ValueError):
        LLMSettings(provider="openai", base_url=url, model="test")


def test_openai_timeout_has_no_mock_fallback():
    def timeout(request):
        raise httpx.ReadTimeout("private URL and secret", request=request)
    adapter = OpenAIAdapter(LLMSettings(provider="openai", base_url="https://model.invalid/v1", model="test"),
                            httpx.MockTransport(timeout))
    with pytest.raises(LLMError) as error:
        adapter.complete([], [])
    assert "private URL" not in str(error.value)
