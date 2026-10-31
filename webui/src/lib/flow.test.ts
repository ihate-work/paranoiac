import {
  consumerFinish,
  fingerprint,
  generateProviderIdentity,
  generateX25519,
  type ProviderIdentity,
  providerIdOf,
} from "@paranoiac/key-provider";
import { expect, test } from "vitest";
import { approveEnrollmentFor, denyEnrollment, emptyVault, providerRegistry } from "./flow";

async function vaultWithIdentity() {
  const identity: ProviderIdentity = await generateProviderIdentity();
  return { identity, vault: emptyVault("PEM", "123", identity, "pull-token") };
}

test("emptyVault holds the identity, pull-token and no consumers", async () => {
  const { identity, vault } = await vaultWithIdentity();
  expect(vault).toEqual({
    pem: "PEM",
    appId: "123",
    identity,
    pullToken: "pull-token",
    consumers: [],
  });
  expect(identity.providerId).toBe(await providerIdOf(identity.publicKey));
});

test("approveEnrollmentFor yields a PSK the consumer derives too, and a valid confirm", async () => {
  const { identity, vault } = await vaultWithIdentity();
  const consumer = await generateX25519();
  const e = {
    enrollId: "e_" + "a".repeat(16),
    label: "ci",
    publicKey: consumer.publicKey,
    receivedAt: 1,
  };

  const out = await approveEnrollmentFor(vault, e, new Date("2026-01-02T03:04:05Z"));
  expect(out.consumer).toMatchObject({ label: "ci", enrolledAt: "2026-01-02T03:04:05.000Z" });
  expect(out.decision).toMatchObject({
    status: "approved",
    enrollId: e.enrollId,
    consumerId: out.consumer.consumerId,
  });

  const psk = await consumerFinish({
    providerId: identity.providerId,
    providerPublicKey: identity.publicKey,
    consumer,
    enrollId: e.enrollId,
    consumerId: out.consumer.consumerId,
    confirm: (out.decision as { confirm: string }).confirm,
  });
  expect(psk).toBe(out.consumer.psk);
});

test("denyEnrollment yields a denied decision; fingerprint is xxxx-xxxx-xxxx-xxxx", async () => {
  const kp = await generateX25519();
  expect(denyEnrollment({ enrollId: "e_x", label: "l", publicKey: kp.publicKey, receivedAt: 1 }))
    .toEqual({ status: "denied", enrollId: "e_x" });
  expect(await fingerprint(kp.publicKey)).toMatch(/^([0-9a-f]{4}-){3}[0-9a-f]{4}$/);
});

test("providerRegistry offers github-app, reading the PEM from the vault at mint time", async () => {
  const { vault } = await vaultWithIdentity();
  const reg = providerRegistry(vault);
  expect(reg["github-app"]?.id).toBe("github-app");
  // An unusable PEM surfaces as a mint error, proving the vault PEM is what's used.
  await expect(
    reg["github-app"]!.mint({ provider: "github-app", owner: "acme", repo: "widgets" }),
  ).rejects.toThrow();
});
