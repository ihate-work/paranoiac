import type { Scope } from "@paranoiac/shared";
import { importAppKey, signAppJwt } from "../crypto";
import type { FetchLike, KeyProvider, MintedKey } from "../provider";

/** Permissions applied when a request names none (v0.1 fork H). */
export const DEFAULT_GITHUB_PERMISSIONS: Record<string, string> = { contents: "read" };

export interface GithubAppOptions {
  appId: string;
  /** Called on every mint, so a rotated/edited key file is picked up without a restart. */
  readPrivateKey: () => string | Promise<string>;
  /** Override for tests / GitHub Enterprise Server. */
  apiBase?: string;
  fetch?: FetchLike;
  now?: () => number;
}

/** Never folded into a push token automatically: they reach past the repo's code and CI. */
const NEVER_AUTO = new Set(["administration", "secrets", "environments"]);

/**
 * A push-grade request (`contents: write`: what git and gh ask for, and neither can name more)
 * is widened to everything the installation holds, minus NEVER_AUTO. GitHub rejects workflow
 * pushes, `gh issue list` etc. otherwise. Never overrides what was requested; the installation's
 * own grant is the ceiling, and the token stays scoped to the one repo.
 */
export function withInstalledPermissions(
  requested: Record<string, string>,
  installed: Record<string, string> | undefined,
): Record<string, string> {
  if (requested.contents !== "write" || !installed) return requested;
  const extra = Object.fromEntries(
    Object.entries(installed).filter(([k, v]) => !NEVER_AUTO.has(k) && k !== "metadata"),
  );
  return { ...extra, ...requested };
}

export interface MintParams {
  pem: string;
  appId: string;
  owner: string;
  repo: string;
  permissions?: Record<string, string>;
  apiBase?: string;
  fetch?: FetchLike;
  now?: number;
}

/**
 * Mint a GitHub App installation access token:
 *   1. sign a short-lived app-JWT (RS256) from the PEM,
 *   2. resolve the installation for owner/repo,
 *   3. exchange for a `ghs_…` token scoped to the single repo + permissions.
 * Throws on any non-OK GitHub response.
 */
export async function mintInstallationToken(p: MintParams): Promise<MintedKey> {
  const f = p.fetch ?? (globalThis.fetch as FetchLike);
  const api = (p.apiBase ?? "https://api.github.com").replace(/\/+$/, "");
  const signer = await importAppKey(p.pem);
  const jwt = await signAppJwt(signer, p.appId, 120, p.now);
  const headers: Record<string, string> = {
    authorization: `Bearer ${jwt}`,
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    "user-agent": "paranoiac",
  };

  const instRes = await f(
    `${api}/repos/${encodeURIComponent(p.owner)}/${encodeURIComponent(p.repo)}/installation`,
    { headers },
  );
  if (!instRes.ok) throw new Error(`installation lookup failed (${instRes.status})`);
  const inst = (await instRes.json()) as { id: number; permissions?: Record<string, string> };
  const installationId = inst.id;

  const body: { repositories: string[]; permissions?: Record<string, string> } = {
    repositories: [p.repo],
  };
  if (p.permissions) body.permissions = withInstalledPermissions(p.permissions, inst.permissions);

  const tokRes = await f(`${api}/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!tokRes.ok) throw new Error(`token mint failed (${tokRes.status})`);
  const tok = (await tokRes.json()) as { token: string; expires_at: string };
  return { token: tok.token, expiresAt: tok.expires_at };
}

export function createGithubAppProvider(o: GithubAppOptions): KeyProvider {
  return {
    id: "github-app",
    /** `DELETE /installation/token`: authenticated by the token being deleted. */
    async revoke(token: string) {
      const f = o.fetch ?? (globalThis.fetch as FetchLike);
      const res = await f(`${o.apiBase ?? "https://api.github.com"}/installation/token`, {
        method: "DELETE",
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/vnd.github+json",
          "x-github-api-version": "2022-11-28",
          "user-agent": "paranoiac",
        },
      });
      // 401 = already expired or revoked: that is the state we wanted.
      if (!res.ok && res.status !== 401) throw new Error(`token revoke failed (${res.status})`);
    },
    describe(scope: Scope) {
      if (scope.provider !== "github-app") return `unsupported scope ${scope.provider}`;
      const perms = scope.permissions ?? DEFAULT_GITHUB_PERMISSIONS;
      const list = Object.entries(perms).map(([k, v]) => `${k}=${v}`).join(",");
      const push = perms.contents === "write" ? " (+ everything else the app holds, minus administration/secrets/environments)" : "";
      return `github-app ${scope.owner}/${scope.repo} ${list}${push}`;
    },
    async mint(scope: Scope) {
      if (scope.provider !== "github-app") {
        throw new Error(`unsupported provider: ${scope.provider}`);
      }
      return mintInstallationToken({
        pem: await o.readPrivateKey(),
        appId: o.appId,
        owner: scope.owner,
        repo: scope.repo,
        permissions: scope.permissions ?? DEFAULT_GITHUB_PERMISSIONS,
        apiBase: o.apiBase,
        fetch: o.fetch,
        now: o.now?.(),
      });
    },
  };
}
