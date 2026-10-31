import {
  decodeRequestPayload,
  type PendingRequest,
  type RequestOutcome,
  type SignedTokenRequest,
  type TokenRequestBody,
} from "@paranoiac/shared";
import { deriveConsumerKeys, sealResponse, verifyRequestMac } from "./crypto";
import type { ProviderRegistry } from "./provider";

/** A consumer this provider has enrolled. */
export interface ConsumerRecord {
  consumerId: string;
  psk: string; // base64url, 32 bytes
  label: string;
  enrolledAt?: string;
}

/** A pending request that has passed every check the human would rely on. */
export interface VerifiedRequest {
  signed: SignedTokenRequest;
  body: TokenRequestBody;
  consumer: ConsumerRecord;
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
  consumers: ConsumerRecord[],
  nowS = Math.floor(Date.now() / 1000),
): Promise<Verification> {
  let body: TokenRequestBody;
  try {
    body = decodeRequestPayload(p.signed.payload);
  } catch {
    return { ok: false, reason: "undecodable payload" };
  }
  const consumer = consumers.find((w) => w.consumerId === body.consumerId);
  if (!consumer) return { ok: false, reason: `unknown consumer ${body.consumerId}` };

  const keys = await deriveConsumerKeys(consumer.psk);
  if (!(await verifyRequestMac(keys.kAuth, p.signed.payload, p.signed.mac))) {
    return { ok: false, reason: `bad MAC from ${consumer.label}` };
  }
  if (body.issuedAt < nowS - PAST_S || body.issuedAt > nowS + FUTURE_S) {
    return { ok: false, reason: `stale request from ${consumer.label}` };
  }
  return {
    ok: true,
    request: {
      signed: p.signed,
      body,
      consumer,
      observedIp: p.observedIp,
      receivedAt: p.receivedAt,
    },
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
  /** Told about every token minted, so a front-end can revoke it later. */
  onIssued?: (t: { token: string; expiresAt: string }) => void,
): Promise<RequestOutcome> {
  const { body, consumer } = req;
  try {
    const provider = providers[body.scope.provider];
    if (!provider) throw new Error(`provider not configured: ${body.scope.provider}`);
    const { token, expiresAt } = await provider.mint(body.scope);
    onIssued?.({ token, expiresAt });
    const keys = await deriveConsumerKeys(consumer.psk);
    const response = await sealResponse(
      keys,
      { token, expiresAt, requestId: body.requestId },
      body.requestId,
      body.consumerId,
    );
    return { status: "issued", consumerId: body.consumerId, requestId: body.requestId, response };
  } catch (err) {
    return errorOutcome(req, err instanceof Error ? err.message : String(err));
  }
}

export function deny(req: VerifiedRequest): RequestOutcome {
  return { status: "denied", consumerId: req.body.consumerId, requestId: req.body.requestId };
}

export function errorOutcome(req: VerifiedRequest, detail: string): RequestOutcome {
  return {
    status: "error",
    consumerId: req.body.consumerId,
    requestId: req.body.requestId,
    detail,
  };
}
