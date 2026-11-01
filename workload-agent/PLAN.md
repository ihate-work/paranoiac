# workload-agent (`paranoiac`) — gen2 key-consumer plan

Replaces `key-consumer/cmiw` (bash). Spec of intent: [AGENTS.md](./AGENTS.md). This file is the
decided plan; items marked **(confirm)** are my assumptions, not yet yours.

## Decisions (from the grilling)

| Topic | Decision |
|---|---|
| Runtime | Python >= 3.11, stdlib only. The bin is **one copy-installable file**. |
| Crypto | HKDF/HMAC/SHA-256 via `hmac`/`hashlib`. **X25519 via `openssl`**, secrets only over pipes/fds (never argv, never temp files). **AES-256-CBC decrypt in pure Python** (the CLI only takes `-K` on argv). |
| Layout | Hand-written single file `workload-agent/paranoiac`, sectioned internally. Tests load it by path (`importlib`). No build step, no drift. |
| Name | `paranoiac` replaces `cmiw`. **Fresh identity format**: you re-enroll. `cmiw` and its tests are deleted once the new one passes the same full-stack suite. |
| `register` | `enroll` renamed (X25519 enroll, fingerprint, human approves at the provider). `enroll` stays as an alias. No relay change for this. |
| First cut | `install` (versioned upgrade), `gh` chain loader, `alias` + `git-cred`, `status`/`doctor`. |
| gh scoping | `-R/--repo`, then `GH_REPO`, then the cwd's git `origin`, else fail. Token cached 0600 by owner/repo/perms, reused until 5 min before expiry. |
| Time | Absolute instants (RFC 3339 UTC) everywhere on the wire, never relative periods. See "Deadlines". |

## Commands

```
paranoiac install [--dest DIR] [--overwrite]     # default ~/.local/bin
paranoiac register --relay URL --provider ID [--label N] [--force]   # alias: enroll
paranoiac status                                  # = doctor
paranoiac alias [--install NAME | --install-all]
paranoiac git-cred get                            # alias bin: paranoiac-git-cred
paranoiac gh ...                                  # alias bin: gh (argv[0] dispatch)
paranoiac token --owner O --repo R [--perm k=v]... [--reason ...]   # kept from cmiw: prints a token
```

Dispatch is by `basename(argv[0])` first (`gh`, `paranoiac-git-cred`), then by subcommand.

## `install`

- Copies `__file__` to `DEST/paranoiac` (0755). Never touches PATH; prints the one-liner if DEST is not on it.
- Version identity comes from one text-extractable line near the top of the file, regex-read
  without importing or executing the target:
  `# paranoiac-meta: {"name":"paranoiac","version":"X.Y.Z"}`
  Only this line decides what a file "is", so a locally modified file is still recognised.
- Target missing → install. Target byte-identical → no-op (idempotent). Target has meta →
  rename it to `paranoiac.VERSION+YYYYMMDDTHHMMSSZ`, `chmod -x`, install the new one. No meta
  (unrecognised) → refuse unless `--overwrite`.
- After an upgrade, list the old versions and print the `rm` commands. Never delete anything.
- A dangling or self-pointing `paranoiac` symlink is replaced. A symlink to anything else is not.

## Aliases

- Standalone: `paranoiac-git-cred`. Chain loader: `gh`. Both are symlinks to `paranoiac` in the same dir.
- `alias` lists known aliases and their state, plus the one-liners to run (including the git config
  lines). It never runs them. `--install NAME` / `--install-all` creates only the symlinks.
- A real, non-paranoiac file at the alias path is never overwritten.

## Chain loaders (`gh`, later tofu/ssh/...)

A loader only sets env and execs. The only tool-specific thing in our code is the probe that finds
the real binary (`gh --version`). No flags, subcommands or tool env vars (other than the token
variable we must set) are interpreted.

1. Walk `$PATH` for the tool, skipping any candidate whose `realpath` is this file; it counts as
   real iff `--version` exits 0 (the probe runs with an env guard so another paranoiac can't recurse).
   Nothing found → clear error.
2. Work out the repo: `PARANOIAC_REPO` (our own knob), else the cwd's git `origin`. If found and the
   host is known, request (or take from the cache) a token and set `GH_TOKEN`. If not found, the host
   is unknown, or `GH_TOKEN` is already set: set nothing.
3. `os.execve` the real binary with the original args, no matter what.

Consequences, by design: `gh -R other/repo` still gets the cwd repo's token, every command inside a
clone asks for a token (cached ~55 min), and commands like `gh auth login` need the real gh path.

## Deadlines (instants, not periods)

- Request gets explicit `notBefore` / `notAfter` instants in place of "stale if issuedAt is more
  than N s old". The provider rejects a request outside its window, using only the clock.
- The consumer may ask for a `notAfter` on the **token**. GitHub fixes installation-token
  lifetime at 1h and has no parameter to shorten it, so the provider honours it by tracking it in
  the existing token ledger and **revoking at that instant**; the response reports the effective
  `expiresAt = min(github, requested)`.
- REPL grants become `approve 3 until 18:30` / `for 30m`, where `for` is converted to an
  instant at once and shown as one in `grants`.
- These are additive optional fields in `shared/` schemas. The relay and webui stay compatible.
  **(confirm)** I'd do this as phase 3, after the consumer is at parity, since it touches
  shared, key-provider and relay tests.

## Identity & state (fresh format)

`$PARANOIAC_HOME` (default `~/.config/paranoiac`):

- `identity.json` 0600: `{"version":2,"relay","providerId","consumerId","psk","label","enrolledAt"}`.
  A v1 file (from `cmiw`) is not read; the tool says to re-register with `--force`.
- `tokens.json` 0600, atomic write: cache entries `{owner,repo,perms,token,notAfter}`, pruned on read.
- Env overrides kept for tests: `PARANOIAC_CONSUMER_ID`, `PARANOIAC_PSK`, `PARANOIAC_WORKER_URL`.

## Logging

stdlib `logging` to stderr, `PARANOIAC_LOG=debug|info|warn|error` (default warn; user-facing
progress lines such as "awaiting approval" are info). Tokens, PSKs and keys are never logged,
at any level. stdout carries only the machine-readable result.

## `status` / `doctor`

Prints: version, where the binary lives, relay URL + reachability + round-trip, provider id,
consumer id and label (never the PSK), clock skew against the relay's `Date` header, tokens
cached and when each expires, alias states, git helper config, the real gh found, the Python and
openssl versions (X25519 supported?). Warnings, not failures: not on PATH, an old version still
executable, permissive file modes, skew over 60 s. Exit non-zero only on problems that prevent use.

## Safe use of openssl

- X25519 generate/derive only. Keys go through stdin or inherited pipe fds (`pass_fds`,
  `/dev/fd/N`); no temp files, no secrets in argv. Public keys are not secret.
- An allowlisted `argv`, `env` stripped to PATH/LANG, fixed timeout, and `shell=False` always.
- `status` checks `openssl version` for X25519 and says so clearly instead of failing midway.

## Tests

- `unittest` (stdlib) so tests need no installs: `python3 -m unittest discover workload-agent/tests`.
- Unit: HKDF/HMAC/AES against known vectors and against the TS provider output, base64url,
  PATH walking, install matrix (missing / identical / older / unknown / symlinks), alias safety,
  repo inference, cache expiry, request/response framing, v1-identity refusal.
- The AES decrypt is cross-checked against `openssl enc` in tests only.
- Full stack: `make test-cli` is retargeted at `paranoiac` (relay + daemon + fake GitHub), then
  the same scenarios as today, plus `gh` chain-loading a fake `gh`, install upgrade, and the cache.
- Makefile: `make test-agent`; `make test` includes it.

## Phases

1. Core: file skeleton, logging, crypto, relay client, `register`, `token`, `git-cred`, identity.
   Retarget `make test-cli`, then delete `cmiw` and update `AGENTS.md`/`tailnet-guide`.
2. `install`, `alias`, `status`.
3. `gh` chain loader and the token cache.
4. Deadlines (shared schema + provider ledger revoke-at-instant + REPL `until`).

## Confirmed

1. Revoke-at-`notAfter` expiry design: OK, phase 4.
2. An existing `GH_TOKEN`/`GITHUB_TOKEN` bypasses the loader: OK (implemented).
3. Hosts are **not** assumed to be GitHub: `HOST_KINDS` (host -> provider kind) and `KINDS` (wire
   name, default permissions, git username) are the extension points for GitLab, ssh-CA, etc.
   Today only `github.com` -> `github-app`. The relay/provider scope schema is still github-shaped
   (`owner`/`repo`); generalising it is a shared-schema change for when a second kind exists.
4. The bin is `paranoiac`: OK.

## Status

- Phase 1 (core, register/token/git-cred, `make test-cli` retargeted, `cmiw` deleted): done.
- Phase 2 (install, alias, status) and phase 3 (gh loader, token cache): done early, since they
  were cheap once the core existed. Covered by `make test-agent` and `make test-cli`.
- Phase 4 (deadlines): not started.
- Known gap: a cached token is not revoked-aware. After `consumer revoke` (which kills live tokens
  at GitHub) the cache can still hand out the dead token until it would have expired; a 401 from
  git/gh is the signal. Possible fix: `paranoiac token --fresh` / drop the cache on 401.
