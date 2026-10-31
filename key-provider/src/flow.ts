import {
  decodeRequestPayload,
  type PendingRequest,
  type RequestOutcome,
  type SignedTokenRequest,
  type TokenRequestBody,
} from "@paranoiac/shared";
import { deriveWiKeys, sealResponse, verifyRequestMac } from "./crypto";
import type { ProviderRegistry } from "./provider";

/** A consumer this provider has enrolled. */
export interface ConsumerRecord {
  wiId: string;
  psk: string; // base64url, 32 bytes
  label: string;
  enrolledAt?: string;
}

/** A pending request that has passed every check the human would rely on. */
export interface VerifiedRequest {
  signed: SignedTokenRequest;
  body: TokenRequestBody;
  wi: ConsumerRecord;
  observedIp?: string;
  receivedAt: number;
}

/** Same window as W: [now-5min, now+60s] (doc/milestone-v0.1.md, fork B). */
const PAST_S = 300;
const FUTURE_S = 60;

export type Verification = { ok: true; request: VerifiedRequest } | { ok: false; reason: string };

/**
 * Decode + authenticate a pending request: known consumer, valid MAC, fresh.
 * Anything failing here must never reach a human or the policy.
 */
export async function verifyPending(
  p: PendingRequest,
  wis: ConsumerRecord[],
  nowS = Math.floor(Date.now() / 1000),
): Promise<Verification> {
  let body: TokenRequestBody;
  try {
    body = decodeRequestPayload(p.signed.payload);
  } catch {
    return { ok: false, reason: "undecodable payload" };
  }
  const wi = wis.find((w) => w.wiId === body.wiId);
  if (!wi) return { ok: false, reason: `unknown consumer ${body.wiId}` };

  const keys = await deriveWiKeys(wi.psk);
  if (!(await verifyRequestMac(keys.kAuth, p.signed.payload, p.signed.mac))) {
    return { ok: false, reason: `bad MAC from ${wi.label}` };
  }
  if (body.issuedAt < nowS - PAST_S || body.issuedAt > nowS + FUTURE_S) {
    return { ok: false, reason: `stale request from ${wi.label}` };
  }
  return {
    ok: true,
    request: { signed: p.signed, body, wi, observedIp: p.observedIp, receivedAt: p.receivedAt },
  };
}

/**
 * The approval action: mint at the provider and seal the result to the consumer.
 * A provider failure is returned as an `error` outcome so W audits it and the
 * consumer is told, instead of the request silently timing out.
 */
export async function approve(
  req: VerifiedRequest,
  providers: ProviderRegistry,
): Promise<RequestOutcome> {
  const { body, wi } = req;
  try {
    const provider = providers[body.scope.provider];
    if (!provider) throw new Error(`provider not configured: ${body.scope.provider}`);
    const { token, expiresAt } = await provider.mint(body.scope);
    const keys = await deriveWiKeys(wi.psk);
    const response = await sealResponse(
      keys,
      { token, expiresAt, requestId: body.requestId },
      body.requestId,
      body.wiId,
    );
    return { status: "issued", wiId: body.wiId, requestId: body.requestId, response };
  } catch (err) {
    return errorOutcome(req, err instanceof Error ? err.message : String(err));
  }
}

export function deny(req: VerifiedRequest): RequestOutcome {
  return { status: "denied", wiId: req.body.wiId, requestId: req.body.requestId };
}

export function errorOutcome(req: VerifiedRequest, detail: string): RequestOutcome {
  return { status: "error", wiId: req.body.wiId, requestId: req.body.requestId, detail };
}
