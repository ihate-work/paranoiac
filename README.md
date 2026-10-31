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
- Passwordless by design — a WebAuthn passkey is the identity and gates every issuance; the secret is decrypted on-device only behind a passkey tap.
- Push notification (WebPush) — the device is nudged to approve a pending request.
- Pluggable providers — add a new token type without touching the relay, audit, or notification layers.

## Supported providers

- Github App

More providers (other Git hosts, cloud IAM, registry credentials, …) can be added by implementing the provider interface.

## Headless key-provider (spike)

A Node daemon can stand in for the browser device so the other half can be
tested without a browser tab — **at the cost of the human-in-the-loop guarantee**
(plaintext PEM on disk; `auto` mode mints with no human). Consumers enroll with
`paranoiac enroll` (X25519 key agreement + a fingerprint you compare), and
`paranoiac git-credential` plugs into git. See
[doc/milestone-v0.2-key-provider.md](./doc/milestone-v0.2-key-provider.md).

## Where the secret lives

In v0.1 the GitHub App private key is **enrolled into the device vault** (pasted
once into the webui) and stored encrypted under a passkey via the WebAuthn PRF
extension. It never leaves the device in plaintext and is never held by any
server. Losing the device / clearing browser storage means re-enrolling from the
original `.pem`.

## How it works

> The v0.1 architecture is **device-bound**: the high-value secret never lives on
> any server. See [doc/milestone-v0.1.md](./doc/milestone-v0.1.md) for the full
> design and the decisions behind it.

Three actors:

- **Device (H)** — a webui/PWA on the operator's device. Holds the GitHub App
  private key, **encrypted at rest under a passkey** (WebAuthn PRF). A human
  approves each token issuance with a passkey tap.
- **Workload Identity (WI)** — the thing that uses the token (an agent, a CI
  runner, a shared PC). A generated `paranoiac` bash script holding a per-WI
  shared secret.
- **Worker (W)** — a **blind relay** + audit log. It never sees the private key,
  the app-JWT, the shared secret, or the plaintext token — only ciphertext and
  routing/audit metadata.

1. A WI runs `paranoiac request-github-token --owner O --repo R`; the script
   HMAC-signs the request and sends it to W, which queues it and WebPush-nudges
   the device.
2. The human reviews the request and taps their passkey. That decrypts the
   private key on-device, which signs a ≤2-minute app-JWT.
3. The device calls GitHub **directly** to mint an installation token scoped to
   the single repo (default `contents: read`), encrypts it to the WI's secret,
   and hands the ciphertext to W.
4. The WI polls W, decrypts the token, and uses it until it expires.

### Github App provider

For a request scoped to `owner/repo`, the **device** (never the server):

1. Signs a short-lived JWT with the App private key (`iss = app_id`, ≤2 min).
   This JWT only authenticates _as the App_.
2. Exchanges it for an **installation access token** scoped to the requested
   repo + permissions, via `POST /app/installations/{id}/access_tokens`. Github
   returns a `ghs_…` token valid for up to 1 hour.
3. Encrypts the token to the requesting WI; only that WI can decrypt and use it
   (e.g. via a git credential helper, or with the GH CLI) until it expires.

## How to deploy for yourself

### Cloudflare Worker (Wrangler)

```sh
pnpm install
pnpm wrangler deploy
```

The Worker is a blind relay and holds **no** GitHub secret. The only secret it
needs is a VAPID private key for WebPush:

```sh
wrangler secret put VAPID_PRIVATE_KEY      # set VAPID_PUBLIC_KEY in wrangler.toml [vars]
```

The GitHub App private key is enrolled into the **device** later (via the webui),
not configured on the Worker.

### Cloudflare Worker (terraform/tofu)

Apply the module under `infra/` (or your IaC dir) to provision the Worker and its secrets:

```sh
tofu init
tofu apply
```

## Code

A pnpm workspace:

- `shared/` — zod schemas + the H⇄WI crypto contract, shared by api and webui.
- `api/` — the **blind relay** + audit log. [hono](https://hono.dev) on Cloudflare Workers (wrangler), [Drizzle ORM](https://orm.drizzle.team) over Cloudflare D1, zod for validation. Holds no GitHub secret.
- `webui/` — the device (H): enrollment, approvals, workload management, and audit. [Vite](https://vite.dev) + preact + PrimeReact, as an installable PWA.
- `cli/paranoiac` — the bash workload-identity client (generated per WI by the webui); depends only on bash, openssl, curl, jq.

See [AGENTS.md](./AGENTS.md) for local development.

## License

Apache 2.0
