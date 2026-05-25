import type { GithubAppTokenRequest } from "@paranoiac/shared";
import type { Provider } from "./types";

/**
 * Mints a Github App installation access token (`ghs_…`) scoped to a repo.
 *
 * Flow (not yet implemented):
 *   1. sign a short-lived JWT with env.GITHUB_APP_PRIVATE_KEY (iss = app id)
 *   2. resolve the installation for `owner`
 *   3. POST /app/installations/{id}/access_tokens with { repositories: [repo] }
 */
export const githubAppProvider: Provider<GithubAppTokenRequest> = {
  id: "github-app",
  async mint(_req, _env) {
    throw new Error("github-app provider: mint() not implemented yet");
  },
};
