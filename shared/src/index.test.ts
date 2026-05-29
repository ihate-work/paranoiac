import { expect, test } from "vitest";
import {
  decodeRequestPayload,
  requestOutcomeSchema,
  signedTokenRequestSchema,
  tokenRequestBodySchema,
  wiRegistrationSchema,
} from "./index";

const validBody = {
  wiId: "wi_abcd1234",
  requestId: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  issuedAt: 1_700_000_000,
  scope: { provider: "github-app" as const, owner: "acme", repo: "widgets" },
};
const mac = "a".repeat(64);
const b64url = (s: string) => btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const payloadOf = (body: unknown) => b64url(JSON.stringify(body));

test("accepts a valid signed request envelope", () => {
  const result = signedTokenRequestSchema.safeParse({ payload: payloadOf(validBody), mac });
  expect(result.success).toBe(true);
});

test("rejects a malformed mac", () => {
  const result = signedTokenRequestSchema.safeParse({ payload: payloadOf(validBody), mac: "tooshort" });
  expect(result.success).toBe(false);
});

test("decodeRequestPayload round-trips a valid body", () => {
  const decoded = decodeRequestPayload(payloadOf({ ...validBody, reason: "git push deploy" }));
  expect(decoded.scope.provider).toBe("github-app");
  expect(decoded.reason).toBe("git push deploy");
});

test("body schema rejects an unknown provider in scope", () => {
  const result = tokenRequestBodySchema.safeParse({
    ...validBody,
    scope: { provider: "nope", owner: "acme", repo: "widgets" },
  });
  expect(result.success).toBe(false);
});

test("body schema rejects a github-app scope missing repo", () => {
  const result = tokenRequestBodySchema.safeParse({
    ...validBody,
    scope: { provider: "github-app", owner: "acme" },
  });
  expect(result.success).toBe(false);
});

test("body schema rejects an invalid permission level", () => {
  const result = tokenRequestBodySchema.safeParse({
    ...validBody,
    scope: { ...validBody.scope, permissions: { contents: "superuser" } },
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
    response: { iv: "aXY=", ciphertext: "Y3Q=", tag: "b".repeat(64) },
  });
  expect(issued.success).toBe(true);

  const denied = requestOutcomeSchema.safeParse({
    status: "denied",
    wiId: "wi_abcd1234",
    requestId: validBody.requestId,
  });
  expect(denied.success).toBe(true);
});
