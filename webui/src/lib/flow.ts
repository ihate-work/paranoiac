import {
  approveEnrollment,
  type ConsumerRecord,
  createGithubAppProvider,
  type ProviderIdentity,
  type ProviderRegistry,
} from "@paranoiac/key-provider";
import type { EnrollmentDecision, PendingEnrollment } from "@paranoiac/shared";

/** The decrypted vault contents. Encrypted at rest under the PRF-derived key. */
export interface Vault {
  /** GitHub App private key (PEM) and id. */
  pem: string;
  appId: string;
  /** This provider's long-term X25519 identity; consumers pin `identity.providerId`. */
  identity: ProviderIdentity;
  /** Issued once by W at registration; authenticates this provider to W. */
  pullToken: string;
  consumers: ConsumerRecord[];
}

export function emptyVault(
  pem: string,
  appId: string,
  identity: ProviderIdentity,
  pullToken: string,
): Vault {
  return { pem, appId, identity, pullToken, consumers: [] };
}

/** The providers this device can mint with (just `github-app`; the PEM is read from the vault). */
export function providerRegistry(vault: Vault): ProviderRegistry {
  return {
    "github-app": createGithubAppProvider({
      appId: vault.appId,
      readPrivateKey: () => vault.pem,
    }),
  };
}

/**
 * Approve an enrollment after the human compared fingerprints: derive the PSK
 * and the key-confirmation MAC. The caller must persist `consumer` to the vault
 * *before* posting `decision`, so a crash can't leave a consumer we hold no key for.
 */
export async function approveEnrollmentFor(
  vault: Vault,
  e: PendingEnrollment,
  now = new Date(),
): Promise<{ consumer: ConsumerRecord; decision: EnrollmentDecision }> {
  const a = await approveEnrollment(vault.identity, {
    enrollId: e.enrollId,
    consumerPublicKey: e.publicKey,
  });
  return {
    consumer: {
      consumerId: a.consumerId,
      psk: a.psk,
      label: e.label,
      enrolledAt: now.toISOString(),
    },
    decision: {
      status: "approved",
      enrollId: e.enrollId,
      consumerId: a.consumerId,
      confirm: a.confirm,
    },
  };
}

export function denyEnrollment(e: PendingEnrollment): EnrollmentDecision {
  return { status: "denied", enrollId: e.enrollId };
}
