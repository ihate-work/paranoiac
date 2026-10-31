# Development

`paranoiac` is a pnpm workspace: `shared/`, `api/`, `key-provider/`, `webui/`,
plus the `cli/paranoiac` bash key-consumer client.

## Prerequisites

- Node.js >= 20
- pnpm 9 (`corepack enable`)

## Setup

```sh
pnpm install
```

## Layout

- `shared/` — zod schemas + the H⇄WI crypto contract. No build step; consumed as TypeScript source.
- `api/` — hono **blind relay** + audit. Drizzle ORM over Cloudflare D1, zod for validation. Runs on Cloudflare Workers via wrangler. Holds no GitHub secret.
- `key-provider/` — `@paranoiac/key-provider`. The core (crypto, X25519 enrollment, `KeyProvider` interface + `github-app`, relay client, approve/deny flow, policy) is browser-safe; `src/node/` is the **headless daemon** (state file, reloadable YAML config/policy, readline REPL, `cli.ts`). See [doc/milestone-v0.2-key-provider.md](./doc/milestone-v0.2-key-provider.md).
- `webui/` — the browser device: Vite + preact + PrimeReact PWA. **Currently broken** against the v0.2 relay (it still uses the v0.1 WI-generation flow) and excluded from the root `typecheck`/`test`; porting it onto `key-provider` core is on the backlog in the v0.2 doc.
- `cli/paranoiac` — bash key-consumer client (bash + openssl + curl + jq): `enroll`, `request-github-token`, `git-credential`. To be renamed `key-consumer`/`cmiw`. Tested by `make test-cli`.

## Common commands

Run from the repo root:

```sh
pnpm typecheck          # typecheck every package
pnpm dev:api            # wrangler dev  (http://localhost:8787)
pnpm dev:webui          # vite dev      (proxies relay paths -> :8787; webui is broken, see Layout)
pnpm provider --config key-provider.yaml   # headless key-provider daemon + REPL
```

Per package: `pnpm --filter @paranoiac/api <script>` etc.

## Testing

```sh
make test           # unit tests (vitest) across all packages except webui, plus test-cli
make test-cli       # full stack, no browser: relay (local D1) + daemon + the real bash client
make e2e            # browser e2e tests, headed (default; webui — currently broken, see Layout)
make e2e-headless   # browser e2e tests, headless
```

Unit tests run under vitest; `webui` uses a jsdom environment. The e2e tests
(`webui/test/e2e/*.e2e.ts`) drive the real app in Chrome via puppeteer-core,
reusing the pinned Chrome and in-repo profile (see the Chrome section below).

### Headed vs. headless

Chrome runs **headed by default** — when a human runs the tests locally they
will usually want to watch the browser interactively. Set `HEADLESS=1` (which
is what `make e2e-headless` does) to run without a window; use this in **CI**,
where there is no display. The same switch applies to the MCP launcher.

## Chrome (MCP & e2e)

A pinned [Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/)
build is managed by `@puppeteer/browsers` and shared by the MCP launcher and the
e2e tests:

- Cache (browser download): `.chrome/cache/`
- Profile (user data dir): `.chrome/profile/`

Both are gitignored. The version defaults to `stable` (latest at run time);
override with `CHROME_VERSION` (e.g. a full `149.0.7827.22` for a reproducible
pin).

```sh
make mcp            # start chrome-devtools-mcp against the pinned Chrome + profile
```

The MCP and e2e share `.chrome/profile/`, so don't run them at the same time —
Chrome locks the profile directory.

## Headless key-provider (`key-provider/`)

A browserless stand-in for the device, for testing the consumer half and the
relay (it **breaks the human-in-the-loop model** — read the Security posture in
the v0.2 doc). Copy `key-provider/key-provider.example.yaml` to
`key-provider.yaml` (gitignored), point `privateKey` at the App PEM, then:

```sh
pnpm provider --config key-provider.yaml            # manual: you approve in the REPL
pnpm provider --config key-provider.yaml --mode auto # policy mints with no human
```

On start it prints the `paranoiac enroll --relay … --provider …` line for the
consumer. The config (policy, PEM path) is re-read on every decision — no
restart. Enrollment always needs a human: compare the fingerprint the consumer
prints with the one the REPL shows, then `approve <n>`.

## API (`api/`)

`api/` is a **blind relay** (see [doc/milestone-v0.1.md](./doc/milestone-v0.1.md)
and [v0.2](./doc/milestone-v0.2-key-provider.md)), not a token minter. Endpoints
(validated with schemas from `@paranoiac/shared`): `/provider/register`,
`/provider/:id`, `/enroll`, `/enroll/response`, `/enroll/decision`, `/pending`
(aggregate long-poll), `/request`, `/outcome`, `/response`, `/wi/revoke`,
`/audit`, `/push/key`. DB-backed behaviour is tested against a real local D1. It holds no GitHub secret — the private key lives only on
the device (H), and the device mints tokens against GitHub directly.

### Local secrets

Never commit secrets. The Worker's only secret is the VAPID key for WebPush.
For local `wrangler dev`, put it in `api/.dev.vars` (gitignored):

```
VAPID_PUBLIC_KEY="…"
VAPID_PRIVATE_KEY="…"
```

For deploys: `wrangler secret put VAPID_PRIVATE_KEY` (set `VAPID_PUBLIC_KEY` as a
`[vars]` entry in `wrangler.toml`). The GitHub App key is enrolled into the webui
device vault, never onto the Worker.

### Database (Drizzle + D1)

```sh
wrangler d1 create paranoiac        # once; paste database_id into wrangler.toml
pnpm --filter @paranoiac/api db:generate       # generate migrations from src/db/schema.ts
pnpm --filter @paranoiac/api db:migrate:local  # apply to local dev D1
pnpm --filter @paranoiac/api db:migrate        # apply to remote D1
```

## WebUI (`webui/`)

PrimeReact targets React, so `vite.config.ts` and `tsconfig.json` alias `react`/`react-dom` to `preact/compat`. The dev server proxies the relay paths (`/wi`, `/request`, `/pending`, `/outcome`, `/response`, `/audit`, `/push`) to the local api worker, and allows `?raw`-importing `cli/paranoiac` from the repo root.
