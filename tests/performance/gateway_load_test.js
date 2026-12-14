import http from "k6/http";
import { check, sleep } from "k6";

export const options = {
  stages: [
    { duration: "10s", target: 10 },
    { duration: "20s", target: 25 },
    { duration: "10s", target: 0 },
  ],
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<1500"],
  },
};

const BASE_URL = __ENV.GATEWAY_URL || "http://127.0.0.1:18480";
const API_KEY = __ENV.GATEWAY_TEST_KEY || "gw_dev_local_test_key_0001";

export default function () {
  const payload = JSON.stringify({
    model: "internal-chat",
    messages: [{ role: "user", content: "Summarize enterprise AI gateway telemetry health." }],
  });

  const res = http.post(`${BASE_URL}/v1/chat/completions`, payload, {
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${API_KEY}`,
    },
  });

  check(res, {
    "status is 200": (r) => r.status === 200,
    "has request_id": (r) => r.body.includes("request_id"),
  });

  sleep(0.2);
}
