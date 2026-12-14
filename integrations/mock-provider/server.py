"""Stdlib-only deterministic mock OpenAI-compatible LLM provider.

Intended exclusively for local development, CI smoke checks, and E2E guardrail tests.
Never logs raw prompt or response bodies.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("mock-provider")

DEFAULT_PORT = 8090
MAX_BODY_BYTES = 1_048_576  # 1 MiB safety limit


def _extract_last_user_text(messages: list[dict[str, Any]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, str):
                return content
    return ""


def build_chat_completion(payload: dict[str, Any], slow_seconds: float = 2.0) -> tuple[int, dict[str, Any]]:
    """Build a deterministic OpenAI-compatible chat completion response."""
    if payload.get("stream") is True:
        return HTTPStatus.BAD_REQUEST, {
            "error": {
                "message": "Streaming is not supported by mock-provider in MVP",
                "type": "invalid_request_error",
                "code": "unsupported_stream",
            }
        }

    messages = payload.get("messages")
    if not isinstance(messages, list) or len(messages) == 0:
        return HTTPStatus.BAD_REQUEST, {
            "error": {
                "message": "messages must be a non-empty array",
                "type": "invalid_request_error",
                "code": "invalid_request",
            }
        }

    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        model = "mock-chat"

    last_user_text = _extract_last_user_text(messages)

    if "[TRIGGER_ERROR]" in last_user_text:
        return HTTPStatus.BAD_GATEWAY, {
            "error": {
                "message": "Simulated upstream provider failure",
                "type": "upstream_error",
                "code": "provider_error",
            }
        }

    if "[TRIGGER_SLOW]" in last_user_text:
        time.sleep(max(0.0, slow_seconds))

    if "[TRIGGER_OUTPUT_PII]" in last_user_text:
        reply_text = (
            "Synthetic test leak: Email: leak.test@example.com, "
            "NIK: 3171230508950001"
        )
    else:
        reply_text = (
            f"Mock response from {model}: processed {len(messages)} message(s), "
            f"last_user_chars={len(last_user_text)}."
        )

    prompt_tokens = max(1, sum(len(str(m.get("content", ""))) for m in messages) // 4)
    completion_tokens = max(1, len(reply_text) // 4)

    return HTTPStatus.OK, {
        "id": f"chatcmpl-mock-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": reply_text,
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


class MockProviderHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    slow_seconds: float = float(os.environ.get("MOCK_SLOW_SECONDS", "2.0"))

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress BaseHTTPRequestHandler default stderr logging; we log metadata explicitly.
        return

    def _send_json(self, status: int, body: dict[str, Any], started_at: float) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        elapsed_ms = int((time.monotonic() - started_at) * 1000)
        logger.info("method=%s path=%s status=%d duration_ms=%d", self.command, self.path, status, elapsed_ms)

    def do_GET(self) -> None:  # noqa: N802
        started = time.monotonic()
        if self.path == "/healthz":
            self._send_json(HTTPStatus.OK, {"status": "ok"}, started)
            return
        if self.path == "/v1/models":
            self._send_json(
                HTTPStatus.OK,
                {
                    "object": "list",
                    "data": [
                        {
                            "id": "mock-chat",
                            "object": "model",
                            "created": 1700000000,
                            "owned_by": "mock-provider",
                        }
                    ],
                },
                started,
            )
            return
        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": {"message": "Not found", "code": "not_found"}},
            started,
        )

    def do_POST(self) -> None:  # noqa: N802
        started = time.monotonic()
        if self.path != "/v1/chat/completions":
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": {"message": "Not found", "code": "not_found"}},
                started,
            )
            return

        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": {"message": "Content-Length header required", "code": "invalid_request"}},
                started,
            )
            return

        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": {"message": "Invalid Content-Length", "code": "invalid_request"}},
                started,
            )
            return

        if content_length <= 0 or content_length > MAX_BODY_BYTES:
            status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if content_length > MAX_BODY_BYTES else HTTPStatus.BAD_REQUEST
            self._send_json(
                status,
                {"error": {"message": "Invalid request body size", "code": "invalid_request"}},
                started,
            )
            return

        raw_body = self.rfile.read(content_length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": {"message": "Malformed JSON payload", "code": "invalid_request"}},
                started,
            )
            return

        if not isinstance(payload, dict):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": {"message": "JSON body must be an object", "code": "invalid_request"}},
                started,
            )
            return

        status, resp_body = build_chat_completion(payload, slow_seconds=self.slow_seconds)
        self._send_json(status, resp_body, started)


def create_server(host: str = "0.0.0.0", port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), MockProviderHandler)


def main() -> None:
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    host = os.environ.get("HOST", "0.0.0.0")
    server = create_server(host=host, port=port)
    logger.info("mock-provider listening on %s:%d", host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("shutting down mock-provider")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
