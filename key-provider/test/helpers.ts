import { createPublicKey, createVerify, generateKeyPairSync } from "node:crypto";
import { b64urlEncode, type ConsumerRecord, deriveConsumerKeys, signRequestPayload } from "../src";

export function genRsa() {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  return { privateKeyPem: privateKey, publicKeyPem: publicKey };
}

export interface GithubCall {
  url: string;
  method: string;
  body?: any;
}

/**
 * A fake GitHub API (installation lookup + access_tokens) as a fetch. It
 * **verifies the RS256 app-JWT** against `publicKeyPem`, so a wrong key, bad
 * claims or an expired token fail like they would for real.
 */
export function fakeGithub(
  publicKeyPem: string,
  appId: string,
  installations: Record<string, number>,
) {
  const calls: GithubCall[] = [];
  /** Tokens revoked via `DELETE /installation/token`. */
  const revoked: string[] = [];
  /** Force an HTTP status from one endpoint, to test error paths. Mutate between requests. */
  const fail: { install?: number; mint?: number; revoke?: number } = {};
  const handler = async (input: string, init: RequestInit = {}): Promise<Response> => {
    const url = new URL(input);
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url: url.pathname, method, body });
    const j = (status: number, data: unknown) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { "content-type": "application/json" },
      });

    const auth = new Headers(init.headers).get("authorization") ?? "";
    const jwt = auth.replace(/^Bearer /, "");
    // Revocation is authenticated by the installation token itself, not an app-JWT.
    if (method === "DELETE" && url.pathname === "/installation/token") {
      if (fail.revoke) return j(fail.revoke, { message: "forced failure" });
      revoked.push(jwt);
      return new Response(null, { status: 204 });
    }
    const [h, p, s] = jwt.split(".");
    if (!h || !p || !s) return j(401, { message: "no jwt" });
    const ok = createVerify("RSA-SHA256")
      .update(`${h}.${p}`)
      .verify(createPublicKey(publicKeyPem), Buffer.from(s, "base64url"));
    if (!ok) return j(401, { message: "bad signature" });
    const claims = JSON.parse(Buffer.from(p, "base64url").toString());
    const now = Math.floor(Date.now() / 1000);
    if (claims.iss !== appId || claims.exp < now || claims.exp - claims.iat > 660) {
      return j(401, { message: "bad claims" });
    }

    const inst = url.pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/installation$/);
    if (inst) {
      if (fail.install) return j(fail.install, { message: "forced failure" });
      const id = installations[`${inst[1]}/${inst[2]}`];
      return id ? j(200, { id }) : j(404, { message: "Not Found" });
    }
    const tok = url.pathname.match(/^\/app\/installations\/(\d+)\/access_tokens$/);
    if (tok && method === "POST") {
      if (fail.mint) return j(fail.mint, { message: "forced failure" });
      const repo = body?.repositories?.[0] ?? "none";
      return j(201, {
        token: `ghs_fake_${repo}_${Object.keys(body?.permissions ?? {}).join("+")}`,
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
        permissions: body?.permissions,
      });
    }
    return j(404, { message: "Not Found" });
  };
  return { fetch: handler, calls, revoked, fail };
}

export async function makeConsumer(label = "devbox"): Promise<ConsumerRecord> {
  return {
    consumerId: "c_" + b64urlEncode(crypto.getRandomValues(new Uint8Array(12))),
    psk: b64urlEncode(crypto.getRandomValues(new Uint8Array(32))),
    label,
  };
}

export async function signedRequest(
  consumer: ConsumerRecord,
  scope: Record<string, unknown> = { provider: "github-app", owner: "acme", repo: "widgets" },
  over: Record<string, unknown> = {},
) {
  const keys = await deriveConsumerKeys(consumer.psk);
  const body = {
    consumerId: consumer.consumerId,
    requestId: crypto.randomUUID(),
    issuedAt: Math.floor(Date.now() / 1000),
    scope,
    ...over,
  };
  return { body, signed: await signRequestPayload(keys.kAuth, body) };
}
