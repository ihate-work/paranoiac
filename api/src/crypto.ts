/** Small Web Crypto helpers used by the relay. No secrets are derived here. */

const enc = new TextEncoder();

/** Lower-hex SHA-256 of a string (used to store pull-token hashes). */
export async function sha256hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** A url-safe random token (default 32 bytes). Used for consumerId and pull-tokens. */
export function randomToken(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64url(buf);
}

export function base64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64urlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** `b64url(SHA-256(raw X25519 public key)[0:16])`: the provider id consumers pin. */
export async function providerIdOf(publicKeyB64url: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", base64urlToBytes(publicKeyB64url));
  return base64url(new Uint8Array(digest).slice(0, 16));
}
