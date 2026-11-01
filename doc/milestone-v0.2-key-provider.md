# Milestone v0.2 — Headless key-provider (spike)

Goal: run the **provider half** of paranoiac without a browser tab, so the
**consumer half** (the bash client) and the relay can be exercised end to end by
a script — and, as a spike, show that "a key provider" is a general shape the
project can grow into (GitHub App tokens first).

Status: **implemented and tested** (unit + W-on-real-D1 + full-stack bash
consumer; run by hand once through the real CLI/REPL). Decisions below came out of
a grilling session; each is recorded with the alternatives that were rejected.
Not verified: a real GitHub App (the tests use a fake GitHub that checks the
RS256 JWT) and `wrangler dev` (it hangs even for a trivial worker in the
sandbox this was built in — the Worker was exercised through the same Hono app on
a local D1 instead).

> **This breaks the v0.1 trust model on purpose.** v0.1's core promise is a
> human with a passkey taps on _every_ mint. The headless provider has no
> passkey and, in `auto` mode, no human. It holds the App PEM as a plaintext
> file. It exists for testing and for trusted-box experiments, not as a
> replacement for the device. See [Security posture](#security-posture).

## Vocabulary

| v0.1 term       | v0.2 term               | Notes                                                                       |
| --------------- | ----------------------- | --------------------------------------------------------------------------- |
| H (device)      | **key-provider** (role) | Holds the key, approves, mints. The webui _was_ the only one.               |
| WI (workload)   | **key-consumer** (role) | Runs the bash client. Wire field `wiId` was renamed `consumerId` (v0.2.1).  |
| `cli/paranoiac` | `key-consumer/cmiw`     | Renamed after the spike (v0.2.1); identity dir stays `~/.config/paranoiac`. |
| `api/` (W)      | W, unchanged in role    | Still a blind relay.                                                        |

Wire names (`consumerId`, `consumer_registrations`, …) are **not** renamed here; that churn
belongs with the `cmiw` rename.

## What gets built

- `key-provider/` — new workspace package `@paranoiac/key-provider`:
  - **core** (browser-safe: WebCrypto + `fetch` only): crypto, X25519
    enrollment, the `KeyProvider` interface, the `github-app` provider, the relay
    client, approve/deny flow, policy evaluation. Extracted from `webui/src/lib`.
  - **`node/`**: the headless daemon — state file, reloadable config/policy, the
    readline REPL, the CLI entry (`pnpm provider`).
- `api/` — W gains provider-addressed endpoints (below); the v0.1 per-WI
  registration path is removed.
- `key-consumer/cmiw` — gains `enroll` and `git-credential`; the baked-in
  `__WI_ID__/__PSK__/__WORKER_URL__` template placeholders go away in favour of
  an enrolled identity file.
- `webui/` — left broken in the spike, ported afterwards (v0.2.2, see [Backlog](#backlog)).

## Decisions

### 1. Shape: a headless H that speaks the existing protocol

A Node process talking to the real W, doing exactly what the webui does:
pull pending → verify HMAC → decide → mint → seal → post outcome. The consumer
and W cannot tell it from a browser. _Rejected:_ a tokenbroker-style direct HTTP
minting service (skips the relay, HMAC and sealed response — the very things to
be tested); a layered multi-front-end library as the first deliverable (the
package boundary is drawn so it can become that later).

### 2. Modes and approval

`mode` is switchable at runtime from the REPL (and `--mode` at startup):

| mode               | behaviour                                                                                                                                                   |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `manual` (default) | Every verified request lands in the REPL inbox; a human `approve`/`deny`s. Mirrors the browser tab.                                                         |
| `auto`             | The **policy always applies**. `allow` → mint immediately. `deny` → denied outcome (audited). `ask` → falls through to the REPL inbox (semi-auto for free). |

_Rejected:_ "auto mints every HMAC-valid request" (makes the policy decorative).
ML/heuristic accept is out of scope this round.

**Enrollment is always manual**, in both modes.

### 3. Policy: a YAML file, re-read on every use

The pain in tokenbroker was restarting to reload config. Here the config file is
**re-read and re-validated at every decision and every mint** — including the PEM
path. A broken edit never takes the daemon down: the previous good config is
kept, an error is shown, and decisions fail closed (`ask`/`deny`) until it parses.

```yaml
relay: https://paranoiac.example.workers.dev
state: ./key-provider.state.json
providers:
  my-app: # any name; `type` picks the kind (defaults to the name)
    type: github-app
    appId: "3656708"
    privateKey: ~/keys/app.pem # plain file path, read at each mint
# apiBase: https://api.github.com   # override for tests / GHES
policy:
  default: deny # for unmatched requests: deny | ask | allow
  rules: # first match wins
    - label: devbox-agent # consumer label (+ optional `consumerId: c_…` pin)
      provider: github-app
      repos: ["acme/*", "me/widgets"]
      maxPermissions: { contents: write }
      action: allow # allow (default) | deny
```

A rule matches when label (and `wi`, if given), provider and repo glob match.
For `allow`, the requested permissions (default `{contents: read}`) must also be
≤ `maxPermissions` (`read < write < admin`; omitted ⇒ only the default `contents: read`) — otherwise the rule does not match
and evaluation continues. In `manual` mode the policy is advisory: the REPL
shows what it _would_ have done.

**Policy keys on the consumer label**, not `consumer_id` (random, unknown until
enrollment). When an enrollment is approved and no rule mentions its label, the
daemon appends a harmless stub rule (matches nothing) so there is something to
edit. Labels are not unique; pin with `wi:` when it matters.

### 4. Key at rest

The App PEM is a **plaintext file path** (0600), per the spike. The daemon
warns if the file is group/world-readable. Reading goes through one function
(`readPrivateKey`) so a passphrase/keychain `KeyStore` can slot in later.
Per-consumer PSKs live in the daemon's **state file** (0600) — same exposure
class as the PEM.

### 5. Consumer-initiated enrollment (X25519 + fingerprint)

v0.1 generated the WI in the browser and handed the user a script holding the
PSK. v0.2 inverts it: **the consumer generates its identity and asks the
provider to accept it.** W is blind, so the PSK is never sent — it is agreed:

```
provider (once):  generate long-term X25519 key P;  provider_id = b64url(SHA-256(P_pub)[0:16])
                  POST /provider/register {P_pub} → pull-token            (W stores P_pub)

consumer:         GET /provider/<provider_id> → P_pub;  check hash(P_pub) == provider_id   ← pins P
                  generate ephemeral X25519 key C;  enrollId = uuid
                  POST /enroll {providerId, enrollId, label, C_pub}
                  prints   fingerprint(C_pub) = xxxx-xxxx-xxxx-xxxx

provider REPL:    shows  enroll #n  label=…  fingerprint=xxxx-xxxx-xxxx-xxxx
                  human compares the two fingerprints (both terminals are in front of them)
                  approve → consumerId = random; PSK = HKDF(X25519(P, C_pub), info = ctx)
                  confirm = HMAC(k_auth(PSK), "paranoiac/v1/enroll-confirm." enrollId "." consumerId)
                  POST /enroll/decision {enrollId, approved, consumerId, confirm}   (W registers consumerId → provider)

consumer:         polls /enroll/response → {consumerId, confirm}
                  PSK = HKDF(X25519(C, P_pub), info = ctx);  verify confirm;  store identity
```

- `ctx = "paranoiac/v1/enroll-psk\n" enrollId "\n" C_pub "\n" P_pub` (b64url strings).
- `fingerprint(k) = hex(SHA-256(raw k)[0:8])` grouped by 4 — 64 bits, so a
  malicious W cannot grind a substitute key that matches within the enrollment
  window.
- **Why this is safe against a malicious W:** substituting `C_pub` changes the
  fingerprint the human sees (caught by the compare); substituting `P_pub` fails
  the `provider_id` hash pin; W cannot fabricate "approved" because `confirm`
  needs the PSK. The PSK never transits W.
- The human fingerprint compare is _the_ approval signal (an "approve" without
  comparing is the operator's choice, as with SSH host keys).

_Rejected:_ PSK in the clear via W (breaks "W holds nothing secret"); PSK sealed
to a short invite code (offline-brute-forceable by W).

**Addressing/spam:** consumers address a provider by `provider_id` only. W caps
queued enrollments per provider (20, 10-minute TTL) and relies on the human to
deny junk. _Rejected:_ invite codes / shared enrollment secret (more secrets to
leak; the interactive fingerprint already gates).

### 6. W changes (provider-addressed relay)

| Endpoint                  | Actor    | Auth        | Purpose                                                                                     |
| ------------------------- | -------- | ----------- | ------------------------------------------------------------------------------------------- |
| `POST /provider/register` | provider | —           | store `P_pub` (+ optional push sub); returns `providerId`, `pullToken`. 409 if it exists.   |
| `GET /provider/:id`       | consumer | —           | fetch `P_pub` (consumer verifies it against the id)                                         |
| `POST /enroll`            | consumer | —           | queue an enrollment request                                                                 |
| `GET /enroll/response`    | consumer | enrollId    | poll the decision (202 until ready)                                                         |
| `GET /pending?wait=N`     | provider | pull-token  | **aggregate** long-poll (≤25 s): `{requests, enrollments}` for all the provider's consumers |
| `POST /enroll/decision`   | provider | pull-token  | approve/deny; on approve registers `consumerId` → provider                                  |
| `POST /request`           | consumer | HMAC (by P) | unchanged; routes via `consumerId` → provider                                               |
| `POST /outcome`           | provider | pull-token  | unchanged, but the `consumerId` must belong to the caller                                   |
| `GET /response`           | consumer | requestId   | unchanged                                                                                   |
| `POST /consumer/revoke`   | provider | pull-token  | revoke one consumer                                                                         |
| `GET /audit`              | provider | pull-token  | rows for the provider's consumers (optional `consumerId`)                                   |

Tables: `providers`, `consumer_registrations` (now keyed to `provider_id`, no push
sub), `enrollments`, plus the existing `pending_requests`, `responses`,
`audit_log`. v0.1 was never deployed, so the migration history is regenerated as
a single fresh `0000`. WebPush becomes **optional per provider** (nullable
subscription); the headless provider long-polls instead.

Long-poll is a ≤25 s server-side loop over D1 at 1 s granularity; clients fall
back to short polls. _Rejected:_ per-consumer polling (N requests per interval,
latency = interval); SSE (awkward on Workers/D1).

### 7. Consumer (was `key-consumer/cmiw`; now `workload-agent/paranoiac`, see its PLAN.md)

> The bash `cmiw` below was replaced by the python single-file `paranoiac` (same wire protocol, fresh identity file v2).

- `enroll --relay URL --provider ID [--label NAME]` — per §5; writes
  `~/.config/paranoiac/identity.json` (0600; `PARANOIAC_HOME` overrides).
  `PARANOIAC_CONSUMER_ID/PSK/WORKER_URL` env still override (tests).
- `request-github-token` — unchanged behaviour, reads the identity file.
- `git-credential get|store|erase` — the git credential-helper protocol,
  ported from tokenbroker's helper (`host=github.com`, `useHttpPath`,
  `username=x-access-token`). Emits `password_expiry_utc` so git's `cache`
  helper can hold the token; always asks for `contents=write` (git passes no flags).
  Setup:
  ```sh
  git config --global credential.https://github.com.useHttpPath true
  git config --global credential.https://github.com.helper 'cache --timeout=3000'
  git config --global --add credential.https://github.com.helper '!cmiw git-credential'
  ```
- X25519 via `openssl genpkey/pkeyutl` (openssl ≥ 3, already required).

### 8. Testing

- Unit tests (vitest, injectable `fetch`): crypto, enrollment (both sides),
  policy, flow, GitHub provider, relay client, state, daemon, REPL.
- **W integration**: the real Hono app against a real local D1 (via wrangler's
  `getPlatformProxy`), applying the real migration — covers the DB flows v0.1
  left untested.
- **`make test-cli`** (replaces `mock-broker.mjs`): real W + the daemon library
  in-process in `auto` mode + a fake GitHub that **verifies the RS256 app-JWT**
  - the real bash client doing `enroll` → `request-github-token` →
    `git-credential`. This is the cross-language crypto check that matters.
- Real GitHub is out of automated scope; run the daemon by hand with your App.

### 9. After the spike: revocation, abuse limits, time-boxed approvals

- **Revoking a consumer kills its live tokens.** Each minted token is kept in the
  state file (0600, with the PSKs; pruned at expiry) so `consumer revoke` can call
  `DELETE /installation/token` for every one still live. Failure is reported, not
  fatal: the token then lives until it expires (≤ 1h), and the message says so.
- **Relay abuse limits** on the three open endpoints (`/provider/register` 10/min,
  `/enroll` 20/min, `/request` 60/min per client, a D1 fixed-window counter keyed by
  `cf-connecting-ip` — empty outside Cloudflare, so local dev shares one bucket), a 16 KB
  body cap, and at most 10 queued requests per consumer. `RATE_LIMIT_OFF=1` disables the
  counter (tests).
- **Time-boxed approvals (REPL).** `approve <n> for 30m` (or `a <n> 2h`, max 24h) approves
  the request _and_ grants "this consumer, this repo, no more permissions than this" for
  the period; matching requests are then minted without a prompt and logged
  (`grant #1: issued …`). `grants` lists, `grants revoke <g>` ends one. Grants are in memory
  only (a restart forgets them), die with their consumer, never override an explicit policy
  `deny` rule, and are ignored while the config is invalid. Enrollments cannot be granted.

## Security posture

| Property                              | v0.1 (device)           | v0.2 headless                            |
| ------------------------------------- | ----------------------- | ---------------------------------------- |
| Human on every mint                   | yes (passkey)           | `manual`: yes (keyboard). `auto`: **no** |
| PEM at rest                           | PRF-encrypted           | **plaintext file**                       |
| PSKs at rest                          | in encrypted vault      | **plaintext state file**                 |
| W learns secrets                      | no                      | no (PSK agreed, never sent)              |
| Blast radius of daemon box compromise | needs the authenticator | **the App's whole footprint**            |

Mitigations that exist: default-deny policy, scoped single-repo tokens (≤1 h),
`auto` mode prints a loud banner, 0600 permission warnings, per-consumer
revocation, and W's audit of every outcome. Nothing here makes `auto` safe on a
machine you don't fully trust.

## Backlog

- ~~Port the webui onto the new protocol and `@paranoiac/key-provider` core~~ — done in
  v0.2.2: duplicated crypto/flow deleted (`webui/src/lib/crypto.ts` is vault-only),
  Inbox (enrollments + requests), Consumers, Audit, provider registration with an
  optional push sub. **Not verified in a real browser** (passkey PRF can't be driven
  headless); covered by typecheck, `vite build` and unit tests only.
- webui follow-ups: no policy/auto mode there; the e2e only smoke-tests the shell.
- ~~Rename `cli/` → `key-consumer/`, script → `cmiw`, wire `wiId` → `consumerId`~~ — done in v0.2.1.
- Passphrase/keychain `KeyStore`; ML/heuristic semi-auto; more providers.
