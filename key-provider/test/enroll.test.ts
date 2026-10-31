import { expect, test } from "vitest";
import {
  approveEnrollment,
  consumerFinish,
  deriveConsumerKeys,
  fingerprint,
  generateProviderIdentity,
  generateX25519,
  openResponse,
  providerIdOf,
  sealResponse,
} from "../src";

const enrollId = () => crypto.randomUUID();

test("provider id is derived from (and pins) the public key", async () => {
  const id = await generateProviderIdentity();
  expect(id.providerId).toHaveLength(22);
  expect(await providerIdOf(id.publicKey)).toBe(id.providerId);
  expect(await providerIdOf((await generateX25519()).publicKey)).not.toBe(id.providerId);
});

test("fingerprint is 64 bits, grouped, stable and key-specific", async () => {
  const a = await generateX25519();
  const b = await generateX25519();
  expect(await fingerprint(a.publicKey)).toMatch(/^[0-9a-f]{4}(-[0-9a-f]{4}){3}$/);
  expect(await fingerprint(a.publicKey)).toBe(await fingerprint(a.publicKey));
  expect(await fingerprint(a.publicKey)).not.toBe(await fingerprint(b.publicKey));
});

test("both sides agree on the PSK without it crossing the wire; sealed responses then open", async () => {
  const provider = await generateProviderIdentity();
  const consumer = await generateX25519();
  const id = enrollId();

  const approval = await approveEnrollment(provider, {
    enrollId: id,
    consumerPublicKey: consumer.publicKey,
  });
  const consumerPsk = await consumerFinish({
    providerId: provider.providerId,
    providerPublicKey: provider.publicKey,
    consumer,
    enrollId: id,
    consumerId: approval.consumerId,
    confirm: approval.confirm,
  });
  expect(consumerPsk).toBe(approval.psk);

  const keys = await deriveConsumerKeys(consumerPsk);
  const box = await sealResponse(
    await deriveConsumerKeys(approval.psk),
    { token: "t" },
    "r",
    approval.consumerId,
  );
  expect(await openResponse(keys, box, "r", approval.consumerId)).toEqual({ token: "t" });
});

test("a substituted provider key is rejected by the provider-id pin", async () => {
  const provider = await generateProviderIdentity();
  const mitm = await generateProviderIdentity();
  const consumer = await generateX25519();
  const id = enrollId();
  const approval = await approveEnrollment(mitm, {
    enrollId: id,
    consumerPublicKey: consumer.publicKey,
  });
  await expect(
    consumerFinish({
      providerId: provider.providerId,
      providerPublicKey: mitm.publicKey,
      consumer,
      enrollId: id,
      consumerId: approval.consumerId,
      confirm: approval.confirm,
    }),
  ).rejects.toThrow(/provider id/);
});

test("a forged 'approved' (no PSK) fails the key confirmation", async () => {
  const provider = await generateProviderIdentity();
  const consumer = await generateX25519();
  const id = enrollId();
  await expect(
    consumerFinish({
      providerId: provider.providerId,
      providerPublicKey: provider.publicKey,
      consumer,
      enrollId: id,
      consumerId: "c_forged000001",
      confirm: "0".repeat(64),
    }),
  ).rejects.toThrow(/confirmation/);
});

test("confirmation is bound to the enrollment and the consumerId", async () => {
  const provider = await generateProviderIdentity();
  const consumer = await generateX25519();
  const id = enrollId();
  const a = await approveEnrollment(provider, {
    enrollId: id,
    consumerPublicKey: consumer.publicKey,
  });
  const base = { providerId: provider.providerId, providerPublicKey: provider.publicKey, consumer };
  await expect(
    consumerFinish({ ...base, enrollId: id, consumerId: "c_someoneelse01", confirm: a.confirm }),
  ).rejects.toThrow(/confirmation/);
  await expect(
    consumerFinish({ ...base, enrollId: enrollId(), consumerId: a.consumerId, confirm: a.confirm }),
  )
    .rejects.toThrow(/confirmation/);
});

test("a substituted consumer key yields a different PSK than the consumer's", async () => {
  const provider = await generateProviderIdentity();
  const consumer = await generateX25519();
  const attacker = await generateX25519();
  const id = enrollId();
  const forAttacker = await approveEnrollment(provider, {
    enrollId: id,
    consumerPublicKey: attacker.publicKey,
  });
  await expect(
    consumerFinish({
      providerId: provider.providerId,
      providerPublicKey: provider.publicKey,
      consumer,
      enrollId: id,
      consumerId: forAttacker.consumerId,
      confirm: forAttacker.confirm,
    }),
  ).rejects.toThrow(/confirmation/);
  // …and the human would have seen a different fingerprint first:
  expect(await fingerprint(attacker.publicKey)).not.toBe(await fingerprint(consumer.publicKey));
});

test("a low-order consumer key is refused", async () => {
  const provider = await generateProviderIdentity();
  await expect(
    approveEnrollment(provider, { enrollId: enrollId(), consumerPublicKey: "A".repeat(43) }),
  ).rejects.toThrow();
});
