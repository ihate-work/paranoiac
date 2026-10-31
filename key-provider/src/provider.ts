import type { Scope } from "@paranoiac/shared";

/** Injectable fetch so every network flow is unit-testable without a network. */
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** What a provider mints: an opaque credential and when it stops working. */
export interface MintedKey {
  token: string;
  /** ISO-8601. */
  expiresAt: string;
}

/**
 * A key provider turns an approved scope into a short-lived credential, using
 * key material only it holds. `github-app` (installation tokens) is the first.
 * The scope union in @paranoiac/shared is what lets new ones slot in.
 */
export interface KeyProvider {
  readonly id: Scope["provider"];
  /** One-line human description of a scope, for the approval UI / REPL. */
  describe(scope: Scope): string;
  mint(scope: Scope): Promise<MintedKey>;
  /** Invalidate a token this provider minted, if the backend supports it (GitHub does). */
  revoke?(token: string): Promise<void>;
}

/** The providers a daemon has configured, by id. */
export type ProviderRegistry = Partial<Record<Scope["provider"], KeyProvider>>;
