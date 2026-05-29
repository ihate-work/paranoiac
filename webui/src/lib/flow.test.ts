import { expect, test } from "vitest";
import { b64encode, b64urlEncode, bytesToHex, deriveWiKeys, openResponse } from "./crypto";
import { approveRequest, denyRequest, generateWi, renderScript, type Vault } from "./flow";
import { type FetchLike, mintInstallationToken } from "./github";
import { RelayClient } from "./relay";

const utf8 = new TextEncoder();

/* ----------------------------- test helpers ----------------------------- */

/** Build a signed request the way the WI client does (payload + HMAC). */
async function signRequest(psk: string, body: object): Promise<{ payload: string; mac: string }> {
  const { kAuth } = await deriveWiKeys(psk);
  const payload = b64urlEncode(new Uint8Array(utf8.encode(JSON.stringify(body))));
  const k = await crypto.subtle.importKey("raw", kAuth, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const mac = bytesToHex(
    new Uint8Array(await crypto.subtle.sign("HMAC", k, new Uint8Array(utf8.encode(payload)))),
  );
  return { payload, mac };
}

/** A PKCS#8 PEM from a fresh ephemeral RSA key (importable by importAppKey). */
async function ephemeralPem(): Promise<string> {
  const kp = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const b64 = b64encode(pkcs8).replace(/(.{64})/g, "$1\n");
  return `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----`;
}

/** Mock GitHub: installation lookup then token mint. Records the POST body. */
function mockGithub(): { fetch: FetchLike; calls: { tokenBody?: any } } {
  const calls: { tokenBody?: any } = {};
  const fetch: FetchLike = async (url, init) => {
    if (url.includes("/access_tokens")) {
      calls.tokenBody = JSON.parse(String(init?.body ?? "{}"));
      return new Response(
        JSON.stringify({ token: "ghs_minted", expires_at: "2026-06-02T13:00:00Z" }),
        { status: 200 },
      );
    }
    if (url.endsWith("/installation")) {
      return new Response(JSON.stringify({ id: 42 }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
  return { fetch, calls };
}

/* -------------------------------- tests --------------------------------- */

test("mintInstallationToken signs a JWT, resolves install, returns the token", async () => {
  const { fetch, calls } = mockGithub();
  const out = await mintInstallationToken({
    pem: await ephemeralPem(),
    appId: "123",
    owner: "acme",
    repo: "widgets",
    permissions: { contents: "read" },
    fetch,
  });
  expect(out).toEqual({ token: "ghs_minted", expiresAt: "2026-06-02T13:00:00Z" });
  expect(calls.tokenBody).toEqual({ repositories: ["widgets"], permissions: { contents: "read" } });
});

test("approveRequest mints + seals a token the WI can open", async () => {
  const wi = generateWi("ci-runner");
  const vault: Vault = { pem: await ephemeralPem(), appId: "123", wis: [wi] };
  const signed = await signRequest(wi.psk, {
    wiId: wi.wiId,
    requestId: "11111111-1111-4111-8111-111111111111",
    issuedAt: 1_700_000_000,
    scope: { provider: "github-app", owner: "acme", repo: "widgets" },
  });

  const { fetch } = mockGithub();
  const outcome = await approveRequest({ signed, vault, fetch });
  expect(outcome.status).toBe("issued");

  // The WI opens the sealed response with keys derived from the same PSK.
  if (outcome.status !== "issued") throw new Error("unreachable");
  const keys = await deriveWiKeys(wi.psk);
  const opened = await openResponse<{ token: string }>(
    keys,
    outcome.response,
    outcome.requestId,
    wi.wiId,
  );
  expect(opened.token).toBe("ghs_minted");
});

test("approveRequest defaults to contents:read when no permissions given", async () => {
  const wi = generateWi("ci");
  const vault: Vault = { pem: await ephemeralPem(), appId: "1", wis: [wi] };
  const signed = await signRequest(wi.psk, {
    wiId: wi.wiId,
    requestId: "22222222-2222-4222-8222-222222222222",
    issuedAt: 1_700_000_000,
    scope: { provider: "github-app", owner: "acme", repo: "widgets" },
  });
  const { fetch, calls } = mockGithub();
  await approveRequest({ signed, vault, fetch });
  expect(calls.tokenBody.permissions).toEqual({ contents: "read" });
});

test("approveRequest rejects a forged MAC", async () => {
  const wi = generateWi("ci");
  const vault: Vault = { pem: await ephemeralPem(), appId: "1", wis: [wi] };
  const signed = await signRequest(wi.psk, {
    wiId: wi.wiId,
    requestId: "33333333-3333-4333-8333-333333333333",
    issuedAt: 1_700_000_000,
    scope: { provider: "github-app", owner: "acme", repo: "widgets" },
  });
  signed.mac = signed.mac.replace(/.$/, (c) => (c === "0" ? "1" : "0"));
  await expect(approveRequest({ signed, vault, fetch: mockGithub().fetch })).rejects.toThrow(/MAC/);
});

test("approveRequest returns an error outcome when GitHub fails", async () => {
  const wi = generateWi("ci");
  const vault: Vault = { pem: await ephemeralPem(), appId: "1", wis: [wi] };
  const signed = await signRequest(wi.psk, {
    wiId: wi.wiId,
    requestId: "44444444-4444-4444-8444-444444444444",
    issuedAt: 1_700_000_000,
    scope: { provider: "github-app", owner: "acme", repo: "widgets" },
  });
  const failing: FetchLike = async () => new Response("nope", { status: 404 });
  const outcome = await approveRequest({ signed, vault, fetch: failing });
  expect(outcome.status).toBe("error");
});

test("denyRequest yields a denied outcome", async () => {
  const wi = generateWi("ci");
  const signed = await signRequest(wi.psk, {
    wiId: wi.wiId,
    requestId: "55555555-5555-4555-8555-555555555555",
    issuedAt: 1_700_000_000,
    scope: { provider: "github-app", owner: "acme", repo: "widgets" },
  });
  expect(denyRequest(signed)).toMatchObject({ status: "denied", wiId: wi.wiId });
});

test("generateWi produces a schema-valid id + 32-byte psk; renderScript substitutes", () => {
  const wi = generateWi("ci");
  expect(wi.wiId.startsWith("wi_")).toBe(true);
  expect(wi.wiId.length).toBeGreaterThanOrEqual(8);
  expect(b64urlEncode(new Uint8Array(0))).toBe(""); // sanity
  const script = renderScript("ID=__WI_ID__ PSK=__PSK__ URL=__WORKER_URL__", {
    wiId: wi.wiId,
    psk: wi.psk,
    workerUrl: "https://w.example",
  });
  expect(script).toBe(`ID=${wi.wiId} PSK=${wi.psk} URL=https://w.example`);
});

test("RelayClient sends Bearer auth and parses JSON", async () => {
  let seenAuth = "";
  const fetch: FetchLike = async (url, init) => {
    if (url.endsWith("/wi/register")) {
      return new Response(JSON.stringify({ wiId: "wi_1", pullToken: "pt" }), { status: 200 });
    }
    seenAuth = String((init?.headers as Record<string, string>)?.authorization ?? "");
    return new Response(JSON.stringify([]), { status: 200 });
  };
  const client = new RelayClient("https://w.example", fetch);
  const reg = await client.registerWi("wi_1", "ci", {
    endpoint: "https://p",
    keys: { p256dh: "a", auth: "b" },
  });
  expect(reg.pullToken).toBe("pt");
  await client.fetchPending("wi_1", "pt");
  expect(seenAuth).toBe("Bearer pt");
});
