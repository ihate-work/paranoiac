import { createPublicKey, createSign, createVerify } from "node:crypto";
import { expect, test } from "vitest";
import {
  deriveConsumerKeys,
  importAppKey,
  openResponse,
  sealResponse,
  signAppJwt,
  signRequestPayload,
  verifyRequestMac,
} from "../src";
import { genRsa, makeConsumer } from "./helpers";

test("request MAC verifies, and fails for a tampered payload or another PSK", async () => {
  const a = await deriveConsumerKeys((await makeConsumer()).psk);
  const b = await deriveConsumerKeys((await makeConsumer()).psk);
  const { payload, mac } = await signRequestPayload(a.kAuth, { hello: "world" });
  expect(await verifyRequestMac(a.kAuth, payload, mac)).toBe(true);
  expect(await verifyRequestMac(a.kAuth, payload + "x", mac)).toBe(false);
  expect(await verifyRequestMac(b.kAuth, payload, mac)).toBe(false);
});

test("subkeys are distinct (no key reuse across MAC and cipher)", async () => {
  const k = await deriveConsumerKeys((await makeConsumer()).psk);
  const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
  expect(new Set([hex(k.kAuth), hex(k.kEnc), hex(k.kMac)]).size).toBe(3);
});

test("sealed response round-trips and is bound to requestId + consumerId", async () => {
  const k = await deriveConsumerKeys((await makeConsumer()).psk);
  const box = await sealResponse(k, { token: "ghs_x" }, "req-1", "c_a");
  expect(await openResponse(k, box, "req-1", "c_a")).toEqual({ token: "ghs_x" });
  await expect(openResponse(k, box, "req-2", "c_a")).rejects.toThrow(/tag/);
  await expect(openResponse(k, box, "req-1", "c_b")).rejects.toThrow(/tag/);
  await expect(
    openResponse(k, { ...box, ciphertext: box.ciphertext.replace(/.$/, "A") }, "req-1", "c_a"),
  ).rejects.toThrow();
});

test("app JWT is a valid RS256 token (PKCS#1 key), with a backdated iat and capped ttl", async () => {
  const { privateKeyPem, publicKeyPem } = genRsa();
  const jwt = await signAppJwt(await importAppKey(privateKeyPem), "123", 99999, 1_700_000_000_000);
  const [h, p, s] = jwt.split(".") as [string, string, string];
  expect(
    createVerify("RSA-SHA256").update(`${h}.${p}`).verify(
      createPublicKey(publicKeyPem),
      Buffer.from(s, "base64url"),
    ),
  ).toBe(true);
  expect(JSON.parse(Buffer.from(p, "base64url").toString())).toEqual({
    iat: 1_700_000_000 - 60,
    exp: 1_700_000_600,
    iss: "123",
  });
});

test("importAppKey accepts PKCS#8 too and rejects junk", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  await expect(importAppKey(privateKey)).resolves.toBeTruthy();
  await expect(importAppKey("not a pem")).rejects.toThrow(/PEM/);
  void createSign;
});
