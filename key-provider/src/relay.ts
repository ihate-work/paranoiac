import {
  type AuditEntry,
  type EnrollmentDecision,
  type ProviderMeta,
  type ProviderPending,
  providerPendingSchema,
  type PushSubscription,
  type RequestOutcome,
} from "@paranoiac/shared";
import type { FetchLike } from "./provider";

/** A non-2xx relay answer, with the status kept for callers that care (409, 401…). */
export class RelayError extends Error {
  constructor(public path: string, public status: number) {
    super(`relay ${path} failed (${status})`);
  }
}

async function json<T>(f: FetchLike, url: string, path: string, init?: RequestInit): Promise<T> {
  const res = await f(url, init);
  if (!res.ok) throw new RelayError(path, res.status);
  return res.json() as Promise<T>;
}

/** Register a new provider (optionally with a WebPush subscription); returns the pull-token to persist (shown once by W). */
export function registerProvider(
  base: string,
  publicKey: string,
  f: FetchLike = globalThis.fetch as FetchLike,
  pushSubscription?: PushSubscription,
): Promise<{ providerId: string; pullToken: string }> {
  return json(f, `${base}/provider/register`, "/provider/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ publicKey, pushSubscription }),
  });
}

/** Thin client for the relay (W), authenticated as one provider by its pull-token. */
export class ProviderRelay {
  constructor(
    private base: string,
    private pullToken: string,
    private fetch: FetchLike = globalThis.fetch as FetchLike,
  ) {}

  /** Swap the credential after re-registering (a relay that lost its database). */
  setPullToken(token: string) {
    this.pullToken = token;
  }

  get currentPullToken(): string {
    return this.pullToken;
  }

  private get<T>(path: string, signal?: AbortSignal): Promise<T> {
    return json(this.fetch, `${this.base}${path}`, path.split("?")[0]!, {
      headers: { authorization: `Bearer ${this.pullToken}` },
      signal,
    });
  }

  private post<T>(path: string, body: unknown): Promise<T> {
    return json(this.fetch, `${this.base}${path}`, path, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${this.pullToken}` },
      body: JSON.stringify(body),
    });
  }

  /** Everything awaiting this provider. `waitSeconds` > 0 long-polls (W caps it at 25). */
  async pending(waitSeconds = 0, signal?: AbortSignal): Promise<ProviderPending> {
    return providerPendingSchema.parse(await this.get(`/pending?wait=${waitSeconds}`, signal));
  }

  /** Publish (or withdraw) this provider's self-description; `listed` is its choice alone. */
  putMeta(meta: ProviderMeta): Promise<{ ok: boolean }> {
    return json(this.fetch, `${this.base}/provider/meta`, "/provider/meta", {
      method: "PUT",
      headers: { "content-type": "application/json", authorization: `Bearer ${this.pullToken}` },
      body: JSON.stringify(meta),
    });
  }

  decideEnrollment(decision: EnrollmentDecision): Promise<{ ok: boolean }> {
    return this.post("/enroll/decision", decision);
  }

  postOutcome(outcome: RequestOutcome): Promise<{ ok: boolean }> {
    return this.post("/outcome", outcome);
  }

  revokeConsumer(consumerId: string): Promise<{ ok: boolean }> {
    return this.post("/consumer/revoke", { consumerId });
  }

  audit(limit = 20, consumerId?: string): Promise<AuditEntry[]> {
    return this.get(
      `/audit?limit=${limit}${consumerId ? `&consumerId=${encodeURIComponent(consumerId)}` : ""}`,
    );
  }
}

/** The slice of the relay a provider front-end uses; tests substitute an in-memory one. */
export type ProviderRelayPort =
  & Pick<ProviderRelay, "pending" | "decideEnrollment" | "postOutcome" | "revokeConsumer" | "audit">
  & Partial<Pick<ProviderRelay, "putMeta">>;
