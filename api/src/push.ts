import type { PushSubscription } from "@paranoiac/shared";
import { base64url, base64urlToBytes } from "./crypto";

/**
 * Best-effort WebPush "tickle" — a payload-less push that wakes H to fetch its
 * pending requests. The VAPID private key is the one operational secret W holds
 * (it is not mint-capable; see doc/milestone-v0.1.md "NOTED EXCEPTION").
 *
 * Payload encryption (RFC 8291) is intentionally NOT implemented in v0.1: H is
 * notified to come fetch, rather than receiving the request inside the push.
 * Any failure here is swallowed — push is a convenience, not a correctness gate
 * (H also shows a pending list on open, and the WI times out at 5 min).
 */
export async function sendTickle(sub: PushSubscription, env: Env): Promise<void> {
  try {
    if (!env.VAPID_PRIVATE_KEY || !env.VAPID_PUBLIC_KEY) return;
    const audience = new URL(sub.endpoint).origin;
    const jwt = await vapidJwt(audience, env);
    await fetch(sub.endpoint, {
      method: "POST",
      headers: {
        TTL: "60",
        Authorization: `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY}`,
        "Content-Length": "0",
      },
    });
  } catch {
    // best-effort: never let a push failure affect the relay response
  }
}

/** Build a signed VAPID (ES256) JWT for the push endpoint's origin. */
async function vapidJwt(audience: string, env: Env): Promise<string> {
  const header = base64url(enc(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const now = Math.floor(Date.now() / 1000);
  const payload = base64url(
    enc(
      JSON.stringify({
        aud: audience,
        exp: now + 12 * 3600,
        sub: env.VAPID_SUBJECT ?? "mailto:admin@paranoiac",
      }),
    ),
  );
  const signingInput = `${header}.${payload}`;

  const key = await importVapidKey(env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY);
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    enc(signingInput),
  );
  return `${signingInput}.${base64url(new Uint8Array(sig))}`;
}

/** Import a raw VAPID keypair (base64url public point + 32-byte private d) as a JWK. */
async function importVapidKey(pub: string, priv: string): Promise<CryptoKey> {
  const point = base64urlToBytes(pub); // 65 bytes: 0x04 ‖ x(32) ‖ y(32)
  const x = base64url(point.slice(1, 33));
  const y = base64url(point.slice(33, 65));
  return crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x, y, d: priv, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
}

function enc(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}
