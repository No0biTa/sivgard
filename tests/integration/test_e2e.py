"""End-to-end P0/MVP acceptance tests against the live 6-container AI Gateway stack."""

from __future__ import annotations

import json
import os
import re
import subprocess
import unittest
import urllib.error
import urllib.request
from typing import Any

DEV_API_KEY = os.environ.get("GATEWAY_TEST_API_KEY", "gw_dev_local_test_key_0001")
DEFAULT_WINDOWS_URL = os.environ.get("GATEWAY_BASE_URL", "http://127.0.0.1:18480")


def _resolve_wsl_gateway_url() -> str:
    podman = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Podman", "podman.exe")
    if not os.path.exists(podman):
        podman = "podman"

    env = os.environ.copy()
    if not env.get("CONTAINER_HOST"):
        ss_out = subprocess.check_output(
            ["wsl", "-d", "podman-machine-default", "--", "ss", "-tlnp"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        m = re.search(r":(\d+)\s+.*sshd", ss_out)
        if m:
            port = m.group(1)
            env["CONTAINER_HOST"] = f"ssh://root@127.0.0.1:{port}/run/podman/podman.sock"
            env["CONTAINER_SSHKEY"] = os.path.join(
                os.environ.get("USERPROFILE", ""),
                ".local",
                "share",
                "containers",
                "podman",
                "machine",
                "machine",
            )

    ip = subprocess.check_output(
        [podman, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "ai-guardrails-gateway"],
        env=env,
        text=True,
    ).strip()
    if not ip:
        raise RuntimeError("Unable to resolve ai-guardrails-gateway container IP")
    return f"http://{ip}:8000"


class GatewayClient:
    def __init__(self) -> None:
        self.use_wsl = False
        self.base_url = DEFAULT_WINDOWS_URL.rstrip("/")
        try:
            with urllib.request.urlopen(f"{self.base_url}/healthz", timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception:
            self.use_wsl = True
            self.base_url = _resolve_wsl_gateway_url()

    def request(
        self,
        method: str,
        path: str,
        api_key: str | None = DEV_API_KEY,
        body: Any = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, Any]:
        url = f"{self.base_url}{path}"
        payload_bytes: bytes | None = raw_body
        if payload_bytes is None and body is not None:
            payload_bytes = json.dumps(body).encode("utf-8")

        headers: dict[str, str] = {}
        if api_key is not None:
            headers["Authorization"] = f"Bearer {api_key}"
        if payload_bytes is not None:
            headers["Content-Type"] = "application/json"

        if not self.use_wsl:
            req = urllib.request.Request(url, data=payload_bytes, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    raw = resp.read().decode("utf-8")
                    return resp.status, self._maybe_json(raw)
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8")
                return exc.code, self._maybe_json(raw)

        cmd = ["wsl", "-d", "podman-machine-default", "--", "curl", "-sS", "-w", "__HTTP_CODE__%{http_code}", "-X", method]
        for k, v in headers.items():
            cmd.extend(["-H", f"{k}: {v}"])
        if payload_bytes is not None:
            cmd.extend(["--data-binary", "@-"])
        cmd.append(url)

        proc = subprocess.run(cmd, input=payload_bytes, capture_output=True, check=True)
        text = proc.stdout.decode("utf-8", errors="replace")
        marker = "__HTTP_CODE__"
        idx = text.rfind(marker)
        if idx < 0:
            raise RuntimeError(f"Missing curl status marker in output: {text!r}")
        status = int(text[idx + len(marker):].strip())
        body_text = text[:idx].strip()
        return status, self._maybe_json(body_text)

    @staticmethod
    def _maybe_json(text: str) -> Any:
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text


class GatewayE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = GatewayClient()

    def test_01_probes_and_metrics(self) -> None:
        s_h, b_h = self.client.request("GET", "/healthz", api_key=None)
        self.assertEqual(s_h, 200)
        self.assertEqual(b_h["status"], "ok")

        s_r, b_r = self.client.request("GET", "/readyz", api_key=None)
        self.assertEqual(s_r, 200)
        self.assertEqual(b_r["status"], "ok")
        self.assertEqual(b_r["checks"]["database"], "ok")
        self.assertEqual(b_r["checks"]["opa"], "ok")
        self.assertEqual(b_r["checks"]["guardrails"], "ok")

        s_m, b_m = self.client.request("GET", "/metrics", api_key=None)
        self.assertEqual(s_m, 200)
        self.assertIn("gateway_requests_total", str(b_m))

    def test_02_list_authorized_models(self) -> None:
        status, body = self.client.request("GET", "/v1/models")
        self.assertEqual(status, 200)
        ids = [m["id"] for m in body["data"]]
        self.assertIn("internal-chat", ids)
        self.assertIn("openai-chat", ids)

    def test_03_invalid_api_key_returns_401(self) -> None:
        status, body = self.client.request("GET", "/v1/models", api_key="gw_invalid_key_999")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "invalid_api_key")
        self.assertTrue(body["request_id"])

    def test_04_unauthorized_model_returns_403(self) -> None:
        status, body = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={"model": "forbidden-model", "messages": [{"role": "user", "content": "hi"}]},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "unauthorized_model")

    def test_05_malformed_and_stream_rejected_400(self) -> None:
        status1, body1 = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={"model": "internal-chat", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        self.assertEqual(status1, 400)
        self.assertEqual(body1["error"]["code"], "invalid_request")

        status2, body2 = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={"model": "internal-chat", "unexpected_field": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        self.assertEqual(status2, 400)
        self.assertEqual(body2["error"]["code"], "invalid_request")

    def test_06_oversized_payload_returns_413(self) -> None:
        huge = {"model": "internal-chat", "messages": [{"role": "user", "content": "x" * 270000}]}
        status, body = self.client.request("POST", "/v1/chat/completions", body=huge)
        self.assertEqual(status, 413)
        self.assertEqual(body["error"]["code"], "payload_too_large")

    def test_07_valid_benign_chat_200(self) -> None:
        status, body = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={"model": "internal-chat", "messages": [{"role": "user", "content": "Jelaskan konsep zero trust."}]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["model"], "internal-chat")
        self.assertTrue(body["request_id"])
        self.assertGreater(body["usage"]["total_tokens"], 0)

    def test_08_pii_across_multiple_messages_masked_before_provider(self) -> None:
        last_msg_raw = "NIK: 3171230508950001"  # 21 chars -> masked "NIK: [NIK_01]" is 13 chars
        status, body = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={
                "model": "internal-chat",
                "messages": [
                    {"role": "user", "content": "Email: demo@example.com"},
                    {"role": "assistant", "content": "Baik, silakan lanjutkan."},
                    {"role": "user", "content": last_msg_raw},
                ],
            },
        )
        self.assertEqual(status, 200)
        reply = body["choices"][0]["message"]["content"]
        self.assertIn("processed 3 message(s)", reply)
        self.assertIn("last_user_chars=13", reply)
        self.assertNotIn("3171230508950001", reply)

    def test_09_input_secret_blocked_422(self) -> None:
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        status, body = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={"model": "internal-chat", "messages": [{"role": "user", "content": f"Use key {aws_key}"}]},
        )
        self.assertEqual(status, 422)
        self.assertEqual(body["error"]["code"], "policy_violation")
        self.assertNotIn(aws_key, json.dumps(body))

    def test_10_output_pii_leak_masked_before_release(self) -> None:
        status, body = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={"model": "internal-chat", "messages": [{"role": "user", "content": "Run [TRIGGER_OUTPUT_PII]"}]},
        )
        self.assertEqual(status, 200)
        reply = body["choices"][0]["message"]["content"]
        self.assertIn("[EMAIL_01]", reply)
        self.assertIn("[NIK_01]", reply)
        self.assertNotIn("leak.test@example.com", reply)
        self.assertNotIn("3171230508950001", reply)

    def test_11_provider_error_returns_502(self) -> None:
        status, body = self.client.request(
            "POST",
            "/v1/chat/completions",
            body={"model": "internal-chat", "messages": [{"role": "user", "content": "[TRIGGER_ERROR]"}]},
        )
        self.assertEqual(status, 502)
        self.assertEqual(body["error"]["code"], "provider_error")


if __name__ == "__main__":
    unittest.main()
