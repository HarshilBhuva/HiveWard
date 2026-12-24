"""Unit tests for OpenAICompatibleLLMClient using mocked httpx transports."""

from __future__ import annotations

import json
import logging

import httpx
import pytest
from pydantic import BaseModel, ConfigDict

from hiveward.runtime.llm_client import LLMClientError, OpenAICompatibleLLMClient


class _DummyOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: str
    score: float


def test_openai_compatible_client_valid_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer test-secret-key"
        body = {
            "choices": [
                {"message": {"content": json.dumps({"verdict": "malicious", "score": 0.9})}}
            ]
        }
        return httpx.Response(200, json=body)

    client = OpenAICompatibleLLMClient(
        base_url="https://mock.local/v1",
        api_key="test-secret-key",
        model="mock-model",
        transport=httpx.MockTransport(handler),
    )
    result = client.complete_json(
        system_prompt="sys",
        user_prompt="usr",
        schema=_DummyOutput,
    )
    assert result.verdict == "malicious"
    assert result.score == 0.9


def test_openai_compatible_client_rejects_extra_fields() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        body = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps({"verdict": "ok", "score": 0.1, "extra": "nope"})
                    }
                }
            ]
        }
        return httpx.Response(200, json=body)

    client = OpenAICompatibleLLMClient(
        base_url="https://mock.local/v1",
        api_key="test-secret-key",
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(LLMClientError):
        client.complete_json(system_prompt="sys", user_prompt="usr", schema=_DummyOutput)


def test_openai_compatible_client_retries_on_timeout_and_hides_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    attempts = 0
    api_token_fixture = "placeholder-token-for-log-redaction-test"  # noqa: S105

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise httpx.ReadTimeout("simulated timeout")
        body = {"choices": [{"message": {"content": json.dumps({"verdict": "ok", "score": 0.5})}}]}
        return httpx.Response(200, json=body)

    with caplog.at_level(logging.WARNING):
        client = OpenAICompatibleLLMClient(
            base_url="https://mock.local/v1",
            api_key=api_token_fixture,
            max_retries=2,
            transport=httpx.MockTransport(handler),
        )
        result = client.complete_json(system_prompt="sys", user_prompt="usr", schema=_DummyOutput)

    assert attempts == 3
    assert result.verdict == "ok"
    assert api_token_fixture not in caplog.text


@pytest.mark.parametrize("status_code", [402, 404])
def test_openai_compatible_client_fails_fast_on_non_retryable_4xx(status_code: int) -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(status_code, json={"error": "client error"})

    client = OpenAICompatibleLLMClient(
        base_url="https://mock.local/v1",
        api_key="placeholder-key-for-test",
        max_retries=2,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(LLMClientError, match=str(status_code)):
        client.complete_json(system_prompt="sys", user_prompt="usr", schema=_DummyOutput)

    assert attempts == 1
