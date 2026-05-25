# paranoiac

A zero-trust token broker. Provider-agnostic by design; the only provider implemented today is Github App tokens.

## Terms

Token: a short-lived opaque string. Issued by a `paranoiac` instance, for a [workload identity](https://www.paloaltonetworks.com/cyberpedia/what-is-workload-identity).

Secret: specifically the secret required to issue a token. High value and long lived, so it never leaves the `paranoiac` instance.

Provider: an implementation that turns a Secret into a Token for one upstream service. Each provider defines its own secret format, token type, and scoping rules. Today the only provider is _Github App_, where the Secret is the App's RSA private key and the Token is an [installation access token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) (`ghs_…`) — scoped to specific repos and permissions, valid for at most 1 hour.

Technically a token is still a secret you don't want to leak. Yet a stolen token would have much smaller blast radius, limited by the token's fine grained scope and short TTL.

## Features

- Keep a high-value secret stored securely, and let less-secured identities (a GH client controlled by an LLM Agent, or a shared PC) request short-lived scoped tokens instead. Github App tokens can be used as a git credential helper, or with the GH CLI.
- Fully auditable
- Optional 2FA : WebAuthn
- Push notification (WebPush)
- Pluggable providers — add a new token type without touching the auth, audit, or notification layers.

## Supported providers

- Github App

More providers (other Git hosts, cloud IAM, registry credentials, …) can be added by implementing the provider interface.

## Supported Secret sources

- env variable
- yaml file
- static file

## How it works

A `paranoiac` instance holds one or more secrets and never releases them. Callers ask for tokens; `paranoiac` authenticates them, then delegates to a provider to mint a narrowly-scoped token on demand.

1. A workload identity requests a token, naming the provider and the scope it wants. `paranoiac` authenticates the caller — by default against an allowlist, optionally with WebAuthn 2FA — and rejects anything off the list.
2. The matching provider mints a fresh, scope-limited token from its secret (see below).
3. The token is returned to the caller; the request is logged for audit and may trigger a WebPush notification.
4. The caller uses the token until it expires.

### Github App provider

For a request scoped to `owner/repo`:

1. `paranoiac` signs a short-lived JWT with the App private key (`iss = app_id`, 10 min max). This JWT only authenticates _as the App_ and cannot touch repo contents.
2. It exchanges the JWT for an **installation access token** scoped to the requested repo(s) and permissions, via `POST /app/installations/{id}/access_tokens`. Github returns a `ghs_…` token valid for up to 1 hour.
3. The caller uses the token (e.g. via a git credential helper, or with the GH CLI) until it expires.

## How to deploy for yourself

### Cloudflare Worker (Wrangler)

```sh
pnpm install
pnpm wrangler deploy
```

Set the Github App private key and identity config as Wrangler secrets / vars before deploying.

### Cloudflare Worker (terraform/tofu)

Apply the module under `infra/` (or your IaC dir) to provision the Worker and its secrets:

```sh
tofu init
tofu apply
```

## Code

A pnpm workspace with three packages:

- `shared/` — zod schemas and types shared by the api and webui.
- `api/` — the token broker. [hono](https://hono.dev) on Cloudflare Workers (wrangler) or Node.js, [Drizzle ORM](https://orm.drizzle.team) over Cloudflare D1 for the audit log, and zod for request validation.
- `webui/` — admin / audit UI built with [Vite](https://vite.dev), preact, and PrimeReact.

See [AGENTS.md](./AGENTS.md) for local development.

## License

Apache 2.0
