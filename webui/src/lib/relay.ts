import type {
  AuditEntry,
  PendingRequest,
  PushSubscription,
  RequestOutcome,
} from "@paranoiac/shared";
import type { FetchLike } from "./github";

/**
 * Thin client for the blind relay (W). H authenticates with the per-WI
 * pull-token (Bearer) on the endpoints that read its data or post outcomes;
 * registration is unauthenticated and returns the pull-token.
 */
export class RelayClient {
  constructor(private base: string, private fetch: FetchLike = globalThis.fetch as FetchLike) {}

  private async json<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await this.fetch(`${this.base}${path}`, init);
    if (!res.ok) throw new Error(`relay ${path} failed (${res.status})`);
    return res.json() as Promise<T>;
  }

  /** Register a WI; returns the pull-token H must store in its vault. */
  registerWi(
    wiId: string,
    label: string,
    pushSubscription: PushSubscription,
  ): Promise<{ wiId: string; pullToken: string }> {
    return this.json("/wi/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ wiId, label, pushSubscription }),
    });
  }

  revokeWi(wiId: string, pullToken: string): Promise<{ ok: boolean }> {
    return this.json("/wi/revoke", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${pullToken}` },
      body: JSON.stringify({ wiId }),
    });
  }

  fetchPending(wiId: string, pullToken: string): Promise<PendingRequest[]> {
    return this.json(`/pending?wiId=${encodeURIComponent(wiId)}`, {
      headers: { authorization: `Bearer ${pullToken}` },
    });
  }

  postOutcome(outcome: RequestOutcome, pullToken: string): Promise<{ ok: boolean }> {
    return this.json("/outcome", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${pullToken}` },
      body: JSON.stringify(outcome),
    });
  }

  audit(wiId: string, pullToken: string, limit = 20): Promise<AuditEntry[]> {
    return this.json(`/audit?wiId=${encodeURIComponent(wiId)}&limit=${limit}`, {
      headers: { authorization: `Bearer ${pullToken}` },
    });
  }

  vapidPublicKey(): Promise<{ publicKey: string }> {
    return this.json("/push/key");
  }
}
