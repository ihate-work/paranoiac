import { expect, test } from "vitest";
import {
  b64encode,
  b64urlDecode,
  b64urlEncode,
  bytesToHex,
  decryptVault,
  deriveVaultKey,
  deriveWiKeys,
  encryptVault,
  importAppKey,
  openResponse,
  sealResponse,
  signAppJwt,
  verifyRequestMac,
} from "./crypto";

const subtle = crypto.subtle;
const utf8 = new TextEncoder();

/** Read one DER TLV at `off`; returns the value byte range. */
function der(buf: Uint8Array, off: number) {
  let p = off + 1;
  let len = buf[p++]!;
  if (len & 0x80) {
    let n = len & 0x7f;
    len = 0;
    while (n-- > 0) len = (len << 8) | buf[p++]!;
  }
  return { tag: buf[off]!, valStart: p, end: p + len };
}

/** Strip a PKCS#8 RSA DER down to its inner PKCS#1, as a "RSA PRIVATE KEY" PEM. */
function pkcs8DerToPkcs1Pem(pkcs8: Uint8Array): string {
  const outer = der(pkcs8, 0); // SEQUENCE
  const version = der(pkcs8, outer.valStart); // INTEGER
  const alg = der(pkcs8, version.end); // AlgorithmIdentifier
  const oct = der(pkcs8, alg.end); // OCTET STRING { pkcs1 }
  const pkcs1 = pkcs8.slice(oct.valStart, oct.end);
  const b64 = b64encode(pkcs1).replace(/(.{64})/g, "$1\n");
  return `-----BEGIN RSA PRIVATE KEY-----\n${b64}\n-----END RSA PRIVATE KEY-----`;
}

test("vault encrypt/decrypt round-trips under a PRF-derived key", async () => {
  const prf = crypto.getRandomValues(new Uint8Array(32)).buffer;
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const key = await deriveVaultKey(prf, salt);
  const vault = { pem: "PEM", app_id: "123", wis: [{ wiId: "wi_x", psk: "p", label: "ci" }] };
  const box = await encryptVault(key, vault);
  expect(await decryptVault(key, box)).toEqual(vault);
});

test("vault decrypt fails with a different PRF output", async () => {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const a = await deriveVaultKey(crypto.getRandomValues(new Uint8Array(32)).buffer, salt);
  const b = await deriveVaultKey(crypto.getRandomValues(new Uint8Array(32)).buffer, salt);
  const box = await encryptVault(a, { secret: 1 });
  await expect(decryptVault(b, box)).rejects.toThrow();
});

test("deriveWiKeys matches the openssl-verified known vector", async () => {
  // psk = 00112233...eeff (32 bytes); k_auth verified byte-for-byte vs openssl.
  const pskHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
  const pskBytes = Uint8Array.from(pskHex.match(/../g)!.map((h) => parseInt(h, 16)));
  const keys = await deriveWiKeys(b64urlEncode(pskBytes));
  expect(bytesToHex(keys.kAuth)).toBe(
    "70d86dc03d9dc9ccd9b82fb49254a3946731dd69d18db04cafb0648d517b46d6",
  );
});

test("verifyRequestMac accepts a valid MAC and rejects a forged one", async () => {
  const psk = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const { kAuth } = await deriveWiKeys(psk);
  const payload = "eyJzb21lIjoicGF5bG9hZCJ9";
  const k = await subtle.importKey("raw", kAuth, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const mac = bytesToHex(
    new Uint8Array(await subtle.sign("HMAC", k, new Uint8Array(utf8.encode(payload)))),
  );
  expect(await verifyRequestMac(kAuth, payload, mac)).toBe(true);
  expect(await verifyRequestMac(kAuth, payload, mac.replace(/.$/, (c) => (c === "0" ? "1" : "0"))))
    .toBe(false);
});

test("sealResponse/openResponse round-trip; tamper is rejected", async () => {
  const { kEnc, kMac } = await deriveWiKeys(
    b64urlEncode(crypto.getRandomValues(new Uint8Array(32))),
  );
  const granted = { token: "ghs_abc", expiresAt: "2026-06-01T13:00:00.000Z", requestId: "rid-1" };
  const box = await sealResponse({ kEnc, kMac }, granted, "rid-1", "wi_1");
  expect(await openResponse({ kEnc, kMac }, box, "rid-1", "wi_1")).toEqual(granted);
  // wrong requestId in the AAD-equivalent binding -> tag mismatch
  await expect(openResponse({ kEnc, kMac }, box, "rid-2", "wi_1")).rejects.toThrow(/tag mismatch/);
});

test("signs a GitHub App JWT (RS256) from a PKCS#1 PEM, verifiable by the public key", async () => {
  // Ephemeral keypair (no committed secret). Derive a PKCS#1 PEM from the
  // exported PKCS#8 to exercise importAppKey's PKCS#1 -> PKCS#8 path, the way a
  // real GitHub App `.pem` (PKCS#1) would arrive.
  const kp = await subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
  const pkcs1Pem = pkcs8DerToPkcs1Pem(pkcs8);

  const signer = await importAppKey(pkcs1Pem);
  const jwt = await signAppJwt(signer, "123456", 120, 1_700_000_000_000);

  const [header, payload, sig] = jwt.split(".") as [string, string, string];
  expect(JSON.parse(new TextDecoder().decode(b64urlDecode(header)))).toMatchObject({
    alg: "RS256",
    typ: "JWT",
  });
  const claims = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
  expect(claims.iss).toBe("123456");
  expect(claims.exp - claims.iat).toBe(180); // 60s backdate + 120s ttl

  // The signature (from the PKCS#1-imported key) verifies under the public key.
  const ok = await subtle.verify(
    "RSASSA-PKCS1-v1_5",
    kp.publicKey,
    new Uint8Array(b64urlDecode(sig)),
    new Uint8Array(utf8.encode(`${header}.${payload}`)),
  );
  expect(ok).toBe(true);
});
