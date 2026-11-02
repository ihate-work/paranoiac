.PHONY: install upgrade dev api api-reset test test-agent test-cli provider e2e e2e-headless mcp

install:
	pnpm install

upgrade:
	pnpm taze -r -w
	pnpm install

dev:
	pnpm --parallel --filter @paranoiac/api --filter @paranoiac/webui dev

# Only the relay (wrangler dev on :8787), with the local D1 migrated first.
# Listens on 0.0.0.0:8787 by default (trusted network only); override with `make api HOST=127.0.0.1` (wrangler --ip) and/or `PORT=8799` (--port).
# SECURITY: only bind 0.0.0.0 on a trusted network (tailnet/LAN). The open endpoints (/request,
# /enroll, /provider/register) are per-IP rate limited and the relay is unauthenticated for
# consumers; the limiter keys on cf-connecting-ip, which is empty locally, so all clients share one bucket.
api:
	pnpm --filter @paranoiac/api db:migrate:local
	pnpm --filter @paranoiac/api dev --var LOG_REQUESTS:1 --ip $(or $(HOST),0.0.0.0) $(if $(PORT),--port $(PORT))

# Wipe the local relay database (registered providers, enrollments, audit). Needed when
# the schema was regenerated while v0.x was undeployed.
api-reset:
	rm -rf api/.wrangler/state/v3/d1

test: test-agent test-cli
	pnpm -r test

# workload-agent unit tests: python stdlib unittest, nothing to install
test-agent:
	python3 -m unittest discover -s workload-agent/tests

# Full stack, no browser, no real GitHub: real relay (local D1) + headless key-provider
# daemon + the real `paranoiac` client (register, token, git-cred, gh loader, token cache,
# also via real `git credential fill`) against a fake GitHub that verifies the app-JWT and
# can fail on demand. Also: grants, token revocation, relay outage/reset recovery.
# Cross-language crypto interop lives here.
test-cli:
	pnpm --filter @paranoiac/key-provider test:cli

# Run the headless key-provider: make provider CONFIG=key-provider.yaml [MODE=auto]
provider:
	pnpm provider --config $(CONFIG) $(if $(MODE),--mode $(MODE))

# Browser e2e tests against the pinned Chrome + in-repo profile. Headed by
# default; `make e2e-headless` (or HEADLESS=1) runs without a window.
e2e:
	pnpm --filter @paranoiac/webui test:e2e

e2e-headless:
	HEADLESS=1 pnpm --filter @paranoiac/webui test:e2e

mcp:
	./scripts/start-devtools-mcp.sh
