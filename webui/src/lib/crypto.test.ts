import { expect, test } from "vitest";
import { decryptVault, deriveVaultKey, encryptVault } from "./crypto";

test("vault encrypt/decrypt round-trips under a PRF-derived key", async () => {
  const prf = crypto.getRandomValues(new Uint8Array(32)).buffer;
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const key = await deriveVaultKey(prf, salt);
  const vault = {
    pem: "PEM",
    appId: "123",
    consumers: [{ consumerId: "c_x", psk: "p", label: "ci" }],
  };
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
