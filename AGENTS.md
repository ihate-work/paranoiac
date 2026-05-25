# Development

`paranoiac` is a pnpm workspace with three packages: `shared/`, `api/`, `webui/`.

## Prerequisites

- Node.js >= 20
- pnpm 9 (`corepack enable`)

## Setup

```sh
pnpm install
```

## Layout

- `shared/` — zod schemas and types shared by api and webui. No build step; consumed as TypeScript source.
- `api/` — hono token broker. Drizzle ORM over Cloudflare D1 (audit log), zod for request validation. Runs on Cloudflare Workers via wrangler.
- `webui/` — Vite + preact + PrimeReact UI.

## Common commands

Run from the repo root:

```sh
pnpm typecheck          # typecheck every package
pnpm dev:api            # wrangler dev  (http://localhost:8787)
pnpm dev:webui          # vite dev      (proxies /token -> :8787)
```

Per package: `pnpm --filter @paranoiac/api <script>` etc.

## Testing

```sh
make test           # unit tests (vitest) across all packages
make e2e            # browser e2e tests, headed (default)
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

## API (`api/`)

The `/token` endpoint validates the request with `tokenRequestSchema` from `@paranoiac/shared`, then dispatches to a provider in `src/providers/`. Add a new token type by implementing the `Provider` interface and registering it in `src/index.ts`.

### Local secrets

Never commit secrets. For local `wrangler dev`, put them in `api/.dev.vars` (gitignored):

```
GITHUB_APP_ID="123456"
GITHUB_APP_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n…"
```

For deploys: `wrangler secret put GITHUB_APP_PRIVATE_KEY`.

### Database (Drizzle + D1)

```sh
wrangler d1 create paranoiac        # once; paste database_id into wrangler.toml
pnpm --filter @paranoiac/api db:generate       # generate migrations from src/db/schema.ts
pnpm --filter @paranoiac/api db:migrate:local  # apply to local dev D1
pnpm --filter @paranoiac/api db:migrate        # apply to remote D1
```

## WebUI (`webui/`)

PrimeReact targets React, so `vite.config.ts` and `tsconfig.json` alias `react`/`react-dom` to `preact/compat`. The dev server proxies `/token` to the local api worker.
