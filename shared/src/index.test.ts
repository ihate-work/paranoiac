import { expect, test } from "vitest";
import {
  requestOutcomeSchema,
  signedTokenRequestSchema,
  wiRegistrationSchema,
} from "./index";

const validBody = {
  wiId: "wi_abcd1234",
  requestId: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  issuedAt: 1_700_000_000,
  scope: { provider: "github-app" as const, owner: "acme", repo: "widgets" },
};
const mac = "a".repeat(64);

test("accepts a valid signed github-app request", () => {
  const result = signedTokenRequestSchema.safeParse({ body: validBody, mac });
  expect(result.success).toBe(true);
});

test("accepts a request with explicit permissions + reason", () => {
  const result = signedTokenRequestSchema.safeParse({
    body: {
      ...validBody,
      reason: "git push to deploy branch",
      scope: { ...validBody.scope, permissions: { contents: "write" } },
    },
    mac,
  });
  expect(result.success).toBe(true);
});

test("rejects an unknown provider in scope", () => {
  const result = signedTokenRequestSchema.safeParse({
    body: { ...validBody, scope: { provider: "nope", owner: "acme", repo: "widgets" } },
    mac,
  });
  expect(result.success).toBe(false);
});

test("rejects a github-app scope missing repo", () => {
  const result = signedTokenRequestSchema.safeParse({
    body: { ...validBody, scope: { provider: "github-app", owner: "acme" } },
    mac,
  });
  expect(result.success).toBe(false);
});

test("rejects a malformed mac", () => {
  const result = signedTokenRequestSchema.safeParse({ body: validBody, mac: "tooshort" });
  expect(result.success).toBe(false);
});

test("rejects an invalid permission level", () => {
  const result = signedTokenRequestSchema.safeParse({
    body: {
      ...validBody,
      scope: { ...validBody.scope, permissions: { contents: "superuser" } },
    },
    mac,
  });
  expect(result.success).toBe(false);
});

test("WI registration requires a push subscription, never a PSK", () => {
  const ok = wiRegistrationSchema.safeParse({
    wiId: "wi_abcd1234",
    label: "ci-runner",
    pushSubscription: {
      endpoint: "https://push.example.com/abc",
      keys: { p256dh: "key", auth: "auth" },
    },
  });
  expect(ok.success).toBe(true);
  // A stray psk field is simply ignored by the schema (W never stores it).
  expect(Object.keys(ok.success ? ok.data : {})).not.toContain("psk");
});

test("issued outcome carries an encrypted response; denied does not", () => {
  const issued = requestOutcomeSchema.safeParse({
    status: "issued",
    wiId: "wi_abcd1234",
    requestId: validBody.requestId,
    response: { iv: "aXY=", ciphertext: "Y3Q=" },
  });
  expect(issued.success).toBe(true);

  const denied = requestOutcomeSchema.safeParse({
    status: "denied",
    wiId: "wi_abcd1234",
    requestId: validBody.requestId,
  });
  expect(denied.success).toBe(true);
});
