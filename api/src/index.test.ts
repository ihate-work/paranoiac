import { expect, test } from "vitest";
import app from "./index";

const env = { DB: {}, GITHUB_APP_ID: "", GITHUB_APP_PRIVATE_KEY: "" } as unknown as Env;

test("rejects a malformed body with 400", async () => {
  const res = await app.request(
    "/token",
    { method: "POST", body: "not json" },
    env,
  );
  expect(res.status).toBe(400);
});

test("rejects an unknown provider with 400", async () => {
  const res = await app.request(
    "/token",
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ provider: "nope", owner: "a", repo: "b" }),
    },
    env,
  );
  expect(res.status).toBe(400);
});

test("unknown route returns 404", async () => {
  const res = await app.request("/nope", { method: "GET" }, env);
  expect(res.status).toBe(404);
});
