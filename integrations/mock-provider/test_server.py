"""Unit tests for the stdlib-only mock LLM provider."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from server import MockProviderHandler, create_server


class MockProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        MockProviderHandler.slow_seconds = 0.05
        cls.server = create_server(host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _request(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_healthz(self) -> None:
        status, body = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"status": "ok"})

    def test_models(self) -> None:
        status, body = self._request("GET", "/v1/models")
        self.assertEqual(status, 200)
        self.assertEqual(body["object"], "list")
        self.assertEqual(body["data"][0]["id"], "mock-chat")

    def test_normal_chat_completion(self) -> None:
        status, body = self._request(
            "POST",
            "/v1/chat/completions",
            {
                "model": "mock-chat",
                "messages": [{"role": "user", "content": "Hello gateway"}],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["object"], "chat.completion")
        self.assertEqual(body["choices"][0]["message"]["role"], "assistant")
        self.assertIn("last_user_chars=13", body["choices"][0]["message"]["content"])
        self.assertGreater(body["usage"]["total_tokens"], 0)

    def test_trigger_output_pii(self) -> None:
        status, body = self._request(
            "POST",
            "/v1/chat/completions",
            {
                "model": "mock-chat",
                "messages": [{"role": "user", "content": "Please run [TRIGGER_OUTPUT_PII]"}],
            },
        )
        self.assertEqual(status, 200)
        content = body["choices"][0]["message"]["content"]
        self.assertIn("leak.test@example.com", content)
        self.assertIn("3171230508950001", content)

    def test_trigger_error(self) -> None:
        status, body = self._request(
            "POST",
            "/v1/chat/completions",
            {
                "model": "mock-chat",
                "messages": [{"role": "user", "content": "[TRIGGER_ERROR]"}],
            },
        )
        self.assertEqual(status, 502)
        self.assertEqual(body["error"]["code"], "provider_error")

    def test_stream_rejected(self) -> None:
        status, body = self._request(
            "POST",
            "/v1/chat/completions",
            {
                "model": "mock-chat",
                "stream": True,
                "messages": [{"role": "user", "content": "Hello"}],
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "unsupported_stream")


if __name__ == "__main__":
    unittest.main()
