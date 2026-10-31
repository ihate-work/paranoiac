/**
 * Device-only vault crypto: AES-GCM encrypt/decrypt of the vault blob under a
 * key derived from the WebAuthn PRF output. Everything protocol-related
 * (request MACs, sealing, enrollment, minting) lives in `@paranoiac/key-provider`.
 */
import { ab, b64decode, b64encode, utf8 } from "@paranoiac/key-provider";

const subtle = crypto.subtle;
const td = new TextDecoder();

/** Derive the AES-GCM vault key from the WebAuthn PRF output + per-install salt. */
export async function deriveVaultKey(
  prfOutput: ArrayBuffer,
  installSalt: Uint8Array,
): Promise<CryptoKey> {
  const ikm = await subtle.importKey("raw", ab(new Uint8Array(prfOutput)), "HKDF", false, [
    "deriveBits",
  ]);
  const raw = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: ab(installSalt), info: utf8("paranoiac/v1/vault") },
    ikm,
    256,
  );
  return subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export interface VaultBox {
  iv: string;
  ciphertext: string;
}

export async function encryptVault(key: CryptoKey, vault: unknown): Promise<VaultBox> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, utf8(JSON.stringify(vault)));
  return { iv: b64encode(iv), ciphertext: b64encode(new Uint8Array(ct)) };
}

export async function decryptVault<T = unknown>(key: CryptoKey, box: VaultBox): Promise<T> {
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(box.iv) },
    key,
    b64decode(box.ciphertext),
  );
  return JSON.parse(td.decode(pt)) as T;
}
