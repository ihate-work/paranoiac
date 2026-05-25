.PHONY: install upgrade dev test e2e e2e-headless mcp

install:
	pnpm install

upgrade:
	pnpm taze -r -w
	pnpm install

dev:
	pnpm --parallel --filter @paranoiac/api --filter @paranoiac/webui dev

test:
	pnpm -r test

# Browser e2e tests against the pinned Chrome + in-repo profile. Headed by
# default; `make e2e-headless` (or HEADLESS=1) runs without a window.
e2e:
	pnpm --filter @paranoiac/webui test:e2e

e2e-headless:
	HEADLESS=1 pnpm --filter @paranoiac/webui test:e2e

mcp:
	./scripts/start-devtools-mcp.sh
