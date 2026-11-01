/**
 * Provider-side crypto. All WebCrypto (works in browsers and Node >= 20); no key
 * material is logged. Mirrors the contract the bash consumer implements (see
 * shared/src/index.ts CRYPTO and workload-agent/paranoiac) so the two interoperate.
 *
 *  - per-consumer keys: HKDF subkeys of the PSK (k_auth / k_enc / k_mac).
 *  - verify a consumer's request MAC; seal the granted token (CBC + HMAC) to it.
 *  - sign the short-lived GitHub App JWT (RS256) from the (PKCS#1/#8) PEM.
 *
 * Extracted from webui/src/lib/crypto.ts (vault/PRF code stays in the webui).
 */
import { CRYPTO } from "@paranoiac/shared";
import {
  ab,
  b64decode,
  b64encode,
  b64urlDecode,
  b64urlEncode,
  bytesToHex,
  concat,
  macEqual,
  utf8,
} from "./encoding";

const subtle = crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

/* ------------------------------- HKDF ----------------------------------- */

export async function hkdfBytes(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  len = 32,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await subtle.importKey("raw", ab(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: ab(salt), info: utf8(info) },
    key,
    len * 8,
  );
  return new Uint8Array(bits);
}

/* ------------------------------ per-WI keys ----------------------------- */

export interface ConsumerKeys {
  kAuth: Uint8Array<ArrayBuffer>;
  kEnc: Uint8Array<ArrayBuffer>;
  kMac: Uint8Array<ArrayBuffer>;
}

/** Derive the three per-consumer subkeys from the PSK (base64url, 32 bytes). */
export async function deriveConsumerKeys(pskB64url: string): Promise<ConsumerKeys> {
  const psk = b64urlDecode(pskB64url);
  const empty = new Uint8Array(0);
  const [kAuth, kEnc, kMac] = await Promise.all([
    hkdfBytes(psk, empty, CRYPTO.hkdfRequestHmac),
    hkdfBytes(psk, empty, CRYPTO.hkdfResponseEnc),
    hkdfBytes(psk, empty, CRYPTO.hkdfResponseMac),
  ]);
  return { kAuth, kEnc, kMac };
}

export async function hmacHex(keyBytes: Uint8Array, message: string): Promise<string> {
  const k = await subtle.importKey("raw", ab(keyBytes), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return bytesToHex(new Uint8Array(await subtle.sign("HMAC", k, utf8(message))));
}

/** Verify a consumer request: mac == HMAC(k_auth, payload). */
export async function verifyRequestMac(
  kAuth: Uint8Array,
  payload: string,
  mac: string,
): Promise<boolean> {
  return macEqual(await hmacHex(kAuth, payload), mac);
}

/** Build a signed request envelope (used by tests; the real consumer is bash). */
export async function signRequestPayload(kAuth: Uint8Array, body: unknown) {
  const payload = b64urlEncode(te.encode(JSON.stringify(body)));
  return { payload, mac: await hmacHex(kAuth, payload) };
}

/* --------------------------- seal the response -------------------------- */

export interface ResponseBox {
  iv: string;
  ciphertext: string;
  tag: string;
}

/** Encrypt-then-MAC the granted token to the consumer (AES-256-CBC + HMAC). */
export async function sealResponse(
  keys: Pick<ConsumerKeys, "kEnc" | "kMac">,
  plaintext: unknown,
  requestId: string,
  consumerId: string,
): Promise<ResponseBox> {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const k = await subtle.importKey("raw", ab(keys.kEnc), { name: "AES-CBC" }, false, ["encrypt"]);
  const ct = new Uint8Array(
    await subtle.encrypt({ name: "AES-CBC", iv }, k, utf8(JSON.stringify(plaintext))),
  );
  const ivB64 = b64encode(iv);
  const ctB64 = b64encode(ct);
  const tag = await hmacHex(keys.kMac, `${ivB64}.${ctB64}.${requestId}.${consumerId}`);
  return { iv: ivB64, ciphertext: ctB64, tag };
}

/** Open a sealed response (verify tag, then decrypt). Used by tests. */
export async function openResponse<T = unknown>(
  keys: Pick<ConsumerKeys, "kEnc" | "kMac">,
  box: ResponseBox,
  requestId: string,
  consumerId: string,
): Promise<T> {
  const expected = await hmacHex(
    keys.kMac,
    `${box.iv}.${box.ciphertext}.${requestId}.${consumerId}`,
  );
  if (!macEqual(expected, box.tag)) throw new Error("response tag mismatch");
  const k = await subtle.importKey("raw", ab(keys.kEnc), { name: "AES-CBC" }, false, ["decrypt"]);
  const pt = await subtle.decrypt(
    { name: "AES-CBC", iv: b64decode(box.iv) },
    k,
    b64decode(box.ciphertext),
  );
  return JSON.parse(td.decode(pt)) as T;
}

/* ----------------------- GitHub App JWT (RS256) ------------------------- */

function derLen(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  const bytes: number[] = [];
  let x = n;
  while (x > 0) {
    bytes.unshift(x & 0xff);
    x >>= 8;
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

/** Wrap a PKCS#1 RSAPrivateKey DER as a PKCS#8 PrivateKeyInfo DER. */
function pkcs1ToPkcs8(pkcs1: Uint8Array): Uint8Array {
  const version = Uint8Array.of(0x02, 0x01, 0x00);
  // AlgorithmIdentifier { rsaEncryption, NULL }
  const algId = Uint8Array.of(
    0x30,
    0x0d,
    0x06,
    0x09,
    0x2a,
    0x86,
    0x48,
    0x86,
    0xf7,
    0x0d,
    0x01,
    0x01,
    0x01,
    0x05,
    0x00,
  );
  const pkOctet = concat(Uint8Array.of(0x04), derLen(pkcs1.length), pkcs1);
  const inner = concat(version, algId, pkOctet);
  return concat(Uint8Array.of(0x30), derLen(inner.length), inner);
}

function pemBody(pem: string): { label: string; der: Uint8Array } {
  const m = pem.match(/-----BEGIN ([^-]+)-----([\s\S]+?)-----END \1-----/);
  if (!m || !m[1] || !m[2]) throw new Error("unrecognised PEM");
  return { label: m[1].trim(), der: b64decode(m[2].replace(/\s+/g, "")) };
}

/** Import a GitHub App private key PEM (PKCS#1 or PKCS#8) as an RS256 signer. */
export async function importAppKey(pem: string): Promise<CryptoKey> {
  const { label, der } = pemBody(pem);
  const pkcs8 = label === "RSA PRIVATE KEY" ? pkcs1ToPkcs8(der) : der;
  return subtle.importKey(
    "pkcs8",
    ab(pkcs8),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

/**
 * Sign a short-lived GitHub App JWT. `iat` is backdated 60s for clock skew;
 * `ttlSeconds` is capped at GitHub's 10-minute maximum (we use ≤2 min).
 */
export async function signAppJwt(
  key: CryptoKey,
  appId: string,
  ttlSeconds: number,
  nowMs = Date.now(),
): Promise<string> {
  const now = Math.floor(nowMs / 1000);
  const ttl = Math.min(ttlSeconds, 600);
  const header = b64urlEncode(te.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payload = b64urlEncode(
    te.encode(JSON.stringify({ iat: now - 60, exp: now + ttl, iss: appId })),
  );
  const signingInput = `${header}.${payload}`;
  const sig = await subtle.sign("RSASSA-PKCS1-v1_5", key, utf8(signingInput));
  return `${signingInput}.${b64urlEncode(new Uint8Array(sig))}`;
}
