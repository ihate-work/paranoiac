import { importAppKey, signAppJwt } from "./crypto";

/** Injectable fetch so the mint flow is unit-testable without network. */
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface MintParams {
  pem: string;
  appId: string;
  owner: string;
  repo: string;
  permissions?: Record<string, string>;
  fetch?: FetchLike;
  now?: number;
}

const API = "https://api.github.com";

/**
 * Mint a GitHub App installation access token, on the device (H):
 *   1. sign a short-lived app-JWT (RS256) from the PEM,
 *   2. resolve the installation for owner/repo,
 *   3. exchange for a `ghs_…` token scoped to the single repo + permissions.
 * Returns the token + its expiry. Throws on any non-OK GitHub response.
 */
export async function mintInstallationToken(
  p: MintParams,
): Promise<{ token: string; expiresAt: string }> {
  const f = p.fetch ?? (globalThis.fetch as FetchLike);
  const signer = await importAppKey(p.pem);
  const jwt = await signAppJwt(signer, p.appId, 120, p.now);
  const headers: Record<string, string> = {
    authorization: `Bearer ${jwt}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    "user-agent": "paranoiac",
  };

  const instRes = await f(
    `${API}/repos/${encodeURIComponent(p.owner)}/${encodeURIComponent(p.repo)}/installation`,
    { headers },
  );
  if (!instRes.ok) throw new Error(`installation lookup failed (${instRes.status})`);
  const installationId = (await instRes.json() as { id: number }).id;

  const body: { repositories: string[]; permissions?: Record<string, string> } = {
    repositories: [p.repo],
  };
  if (p.permissions) body.permissions = p.permissions;

  const tokRes = await f(`${API}/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!tokRes.ok) throw new Error(`token mint failed (${tokRes.status})`);
  const tok = await tokRes.json() as { token: string; expires_at: string };
  return { token: tok.token, expiresAt: tok.expires_at };
}
