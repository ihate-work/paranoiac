/**
 * Consumer-initiated enrollment (doc/milestone-v0.2-key-provider.md §5).
 *
 * The PSK is *agreed*, never sent: X25519 between the provider's long-term key P
 * and the consumer's ephemeral key C, run through HKDF with the enrollment
 * context. The bash consumer (workload-agent/paranoiac `register`) implements the consumer
 * half with openssl; the `consumer*` functions here mirror it for tests.
 */
import { CRYPTO } from "@paranoiac/shared";
import { deriveConsumerKeys, hkdfBytes, hmacHex } from "./crypto";
import {
  ab,
  b64decode,
  b64encode,
  b64urlDecode,
  b64urlEncode,
  bytesToHex,
  macEqual,
} from "./encoding";

const subtle = crypto.subtle;

/** A provider's long-term identity. `privateKey` is PKCS#8, base64 (not url-safe). */
export interface ProviderIdentity {
  providerId: string;
  publicKey: string; // raw 32 bytes, base64url
  privateKey: string; // PKCS#8 DER, base64
}

export interface X25519Keypair {
  publicKey: string; // raw 32 bytes, base64url
  privateKey: string; // PKCS#8 DER, base64
}

export async function generateX25519(): Promise<X25519Keypair> {
  const pair =
    (await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const raw = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey));
  return { publicKey: b64urlEncode(raw), privateKey: b64encode(pkcs8) };
}

/** `b64url(SHA-256(raw public key)[0:16])` — the id consumers pin the key by. */
export async function providerIdOf(publicKey: string): Promise<string> {
  const digest = new Uint8Array(await subtle.digest("SHA-256", ab(b64urlDecode(publicKey))));
  return b64urlEncode(digest.slice(0, 16));
}

export async function generateProviderIdentity(): Promise<ProviderIdentity> {
  const kp = await generateX25519();
  return { ...kp, providerId: await providerIdOf(kp.publicKey) };
}

/** `xxxx-xxxx-xxxx-xxxx`: 64 bits of SHA-256(raw key). The human-compared value. */
export async function fingerprint(publicKey: string): Promise<string> {
  const digest = new Uint8Array(await subtle.digest("SHA-256", ab(b64urlDecode(publicKey))));
  return bytesToHex(digest.slice(0, 8)).match(/.{4}/g)!.join("-");
}

async function agree(privatePkcs8: string, peerPublic: string): Promise<Uint8Array<ArrayBuffer>> {
  const priv = await subtle.importKey("pkcs8", b64decode(privatePkcs8), { name: "X25519" }, false, [
    "deriveBits",
  ]);
  const pub = await subtle.importKey(
    "raw",
    b64urlDecode(peerPublic),
    { name: "X25519" },
    false,
    [],
  );
  const secret = new Uint8Array(
    await subtle.deriveBits({ name: "X25519", public: pub }, priv, 256),
  );
  if (secret.every((b) => b === 0)) throw new Error("degenerate X25519 shared secret");
  return secret;
}

/** HKDF info binds the PSK to this enrollment and both public keys. */
function pskInfo(enrollId: string, consumerPublicKey: string, providerPublicKey: string): string {
  return `${CRYPTO.hkdfEnrollPsk}\n${enrollId}\n${consumerPublicKey}\n${providerPublicKey}`;
}

async function derivePsk(
  secret: Uint8Array,
  enrollId: string,
  consumerPublicKey: string,
  providerPublicKey: string,
): Promise<string> {
  const psk = await hkdfBytes(
    secret,
    new Uint8Array(0),
    pskInfo(enrollId, consumerPublicKey, providerPublicKey),
  );
  return b64urlEncode(psk);
}

async function confirmMac(psk: string, enrollId: string, consumerId: string): Promise<string> {
  const { kAuth } = await deriveConsumerKeys(psk);
  return hmacHex(kAuth, `${CRYPTO.enrollConfirm}.${enrollId}.${consumerId}`);
}

export function newConsumerId(): string {
  return "c_" + b64urlEncode(crypto.getRandomValues(new Uint8Array(12)));
}

export interface EnrollmentApproval {
  consumerId: string;
  psk: string;
  confirm: string;
}

/** Provider half: derive the PSK for an approved enrollment and the key-confirmation MAC. */
export async function approveEnrollment(
  identity: ProviderIdentity,
  e: { enrollId: string; consumerPublicKey: string; consumerId?: string },
): Promise<EnrollmentApproval> {
  const secret = await agree(identity.privateKey, e.consumerPublicKey);
  const psk = await derivePsk(secret, e.enrollId, e.consumerPublicKey, identity.publicKey);
  const consumerId = e.consumerId ?? newConsumerId();
  return { consumerId, psk, confirm: await confirmMac(psk, e.enrollId, consumerId) };
}

/** Consumer half (tests): pin the provider key to its id, derive the PSK, check `confirm`. */
export async function consumerFinish(c: {
  providerId: string;
  providerPublicKey: string;
  consumer: X25519Keypair;
  enrollId: string;
  consumerId: string;
  confirm: string;
}): Promise<string> {
  if ((await providerIdOf(c.providerPublicKey)) !== c.providerId) {
    throw new Error("provider key does not match provider id");
  }
  const secret = await agree(c.consumer.privateKey, c.providerPublicKey);
  const psk = await derivePsk(secret, c.enrollId, c.consumer.publicKey, c.providerPublicKey);
  if (!macEqual(await confirmMac(psk, c.enrollId, c.consumerId), c.confirm)) {
    throw new Error("enrollment confirmation mismatch");
  }
  return psk;
}
