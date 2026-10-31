import { expect, test, vi } from "vitest";
import app from "./index";

// These tests exercise the validation/routing layer that runs *before* any D1
// access, so a stub env is enough. DB-backed flows are covered by relay.integration.test.ts.
const env = {
  DB: {},
  VAPID_PUBLIC_KEY: "",
  VAPID_PRIVATE_KEY: "",
  RATE_LIMIT_OFF: "1",
} as unknown as Env;

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  app.request(
    path,
    {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    },
    env,
  );

test("request logging is opt-in and logs method, path, status, never headers", async () => {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  try {
    await app.request("/provider/short", { headers: { authorization: "Bearer secret" } }, env);
    expect(log).not.toHaveBeenCalled();
    await app.request(
      "/provider/short?x=1",
      { headers: { authorization: "Bearer secret" } },
      { ...env, LOG_REQUESTS: "1" },
    );
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0]![0]).toMatch(/^GET \/provider\/short\?x=1 400 \d+ms$/);
  } finally {
    log.mockRestore();
  }
});

test("provider registration rejects a missing public key", async () => {
  const res = await post("/provider/register", {});
  expect(res.status).toBe(400);
});

test("enroll rejects a malformed enrollment", async () => {
  const res = await post("/enroll", { providerId: "short", enrollId: "nope" });
  expect(res.status).toBe(400);
});

test("provider lookup rejects a malformed id", async () => {
  const res = await app.request("/provider/short", { method: "GET" }, env);
  expect(res.status).toBe(400);
});

const b64url = (s: string) => btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

test("submit rejects a malformed signed request", async () => {
  const res = await post("/request", { payload: "", mac: "nope" });
  expect(res.status).toBe(400);
});

test("submit rejects a stale request before touching the DB", async () => {
  const payload = b64url(JSON.stringify({
    consumerId: "c_abcd1234",
    requestId: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    issuedAt: 1, // ancient
    scope: { provider: "github-app", owner: "acme", repo: "widgets" },
  }));
  const res = await post("/request", { payload, mac: "a".repeat(64) });
  expect(res.status).toBe(400);
});

test("revoke without a pull-token is unauthorized", async () => {
  const res = await post("/consumer/revoke", { consumerId: "c_abcd1234" });
  expect(res.status).toBe(401);
});

test("pending requires a provider pull-token", async () => {
  const res = await app.request("/pending", { method: "GET" }, env);
  expect(res.status).toBe(401);
});

test("enrollment decisions require a provider pull-token", async () => {
  const res = await post("/enroll/decision", {
    status: "denied",
    enrollId: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  });
  expect(res.status).toBe(401);
});

test("response requires consumerId and requestId", async () => {
  const res = await app.request("/response?consumerId=c_abcd1234", { method: "GET" }, env);
  expect(res.status).toBe(400);
});

test("unknown route returns 404", async () => {
  const res = await app.request("/nope", { method: "GET" }, env);
  expect(res.status).toBe(404);
});
