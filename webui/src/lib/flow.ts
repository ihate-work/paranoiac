import {
  decodeRequestPayload,
  type RequestOutcome,
  type SignedTokenRequest,
} from "@paranoiac/shared";
import { b64urlEncode, deriveWiKeys, sealResponse, verifyRequestMac } from "./crypto";
import { type FetchLike, mintInstallationToken } from "./github";

/* ------------------------------- vault ---------------------------------- */

/** A registered workload identity, as held (encrypted) in H's vault. */
export interface VaultWi {
  wiId: string;
  psk: string; // base64url, 32 bytes
  label: string;
  /** Pull-token W issued at registration; authenticates H to W for this WI. */
  pullToken?: string;
}

/** The decrypted vault contents. Encrypted at rest under the PRF-derived key. */
export interface Vault {
  pem: string;
  appId: string;
  wis: VaultWi[];
}

export function emptyVault(pem: string, appId: string): Vault {
  return { pem, appId, wis: [] };
}

/* -------------------------- WI registration ----------------------------- */

/** Mint a fresh WI identity + PSK. The PSK is added to the vault and baked
 *  into the generated script; it never reaches W. */
export function generateWi(label: string): VaultWi {
  const wiId = "wi_" + b64urlEncode(crypto.getRandomValues(new Uint8Array(12)));
  const psk = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  return { wiId, psk, label };
}

/** Fill the bash `paranoiac` template (cli/paranoiac) with this WI's config. */
export function renderScript(
  template: string,
  vars: { wiId: string; psk: string; workerUrl: string },
): string {
  return template
    .replaceAll("__WI_ID__", vars.wiId)
    .replaceAll("__PSK__", vars.psk)
    .replaceAll("__WORKER_URL__", vars.workerUrl);
}

/* --------------------------- approve / deny ----------------------------- */

export interface ApproveOptions {
  signed: SignedTokenRequest;
  vault: Vault;
  fetch?: FetchLike;
  now?: number;
}

/**
 * The approval action (after the human taps the passkey, which is what
 * decrypted `vault`). Re-verifies the request MAC, mints a scoped token at
 * GitHub, and seals it to the WI. Returns the outcome to POST to W.
 *
 * Throws only for conditions that must never have been shown to the human
 * (unknown WI, bad MAC, unsupported provider). A GitHub failure is returned as
 * an `error` outcome so W can audit it and the WI is told.
 */
export async function approveRequest(opts: ApproveOptions): Promise<RequestOutcome> {
  const body = decodeRequestPayload(opts.signed.payload);
  const wi = opts.vault.wis.find((w) => w.wiId === body.wiId);
  if (!wi) throw new Error("unknown workload identity");

  const keys = await deriveWiKeys(wi.psk);
  if (!(await verifyRequestMac(keys.kAuth, opts.signed.payload, opts.signed.mac))) {
    throw new Error("request MAC verification failed");
  }
  if (body.scope.provider !== "github-app") {
    throw new Error(`unsupported provider: ${body.scope.provider}`);
  }

  try {
    const { token, expiresAt } = await mintInstallationToken({
      pem: opts.vault.pem,
      appId: opts.vault.appId,
      owner: body.scope.owner,
      repo: body.scope.repo,
      permissions: body.scope.permissions ?? { contents: "read" },
      fetch: opts.fetch,
      now: opts.now,
    });
    const response = await sealResponse(
      keys,
      { token, expiresAt, requestId: body.requestId },
      body.requestId,
      body.wiId,
    );
    return { status: "issued", wiId: body.wiId, requestId: body.requestId, response };
  } catch (err) {
    return {
      status: "error",
      wiId: body.wiId,
      requestId: body.requestId,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

/** The deny action — no token, just an outcome to relay + audit. */
export function denyRequest(signed: SignedTokenRequest): RequestOutcome {
  const body = decodeRequestPayload(signed.payload);
  return { status: "denied", wiId: body.wiId, requestId: body.requestId };
}
