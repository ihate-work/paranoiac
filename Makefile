.PHONY: install upgrade dev test test-cli provider e2e e2e-headless mcp

install:
	pnpm install

upgrade:
	pnpm taze -r -w
	pnpm install

dev:
	pnpm --parallel --filter @paranoiac/api --filter @paranoiac/webui dev

# webui is excluded until it is ported to the v0.2 protocol (doc/milestone-v0.2-key-provider.md, Backlog).
test: test-cli
	pnpm -r --filter '!@paranoiac/webui' test

# Full stack, no browser: real relay (local D1) + headless key-provider daemon +
# the real bash consumer (enroll, request-github-token, git-credential) against a
# fake GitHub that verifies the app-JWT. Cross-language crypto interop lives here.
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
