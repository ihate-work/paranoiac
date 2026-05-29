# Milestone v0.1 — Issue tokens for a single GitHub App

Goal: a human, holding a passkey, can mint a short-lived GitHub App
**installation access token** (`ghs_…`) scoped to a repo — without any server
ever holding the App's RSA private key in plaintext.

Status: **design locked + implemented.** All forks below are resolved. The code
(shared schemas, the blind-relay Worker, the bash WI client, and the webui
device app) is built; everything headless-verifiable is tested, and the
device-only parts (WebAuthn/PRF, real GitHub mint, push) typecheck and bundle
but need a real device to exercise end-to-end.

> Historical note: this doc was written as a running grilling log. A few early
> sections describe ideas later revised — most notably the WI used an asymmetric
> keypair and AES-GCM in early drafts, but the **locked** design is a **symmetric
> per-WI PSK with AES-256-CBC + HMAC** (openssl-native); see fork M. Where an
> early section and a Resolved/§M entry disagree, the Resolved entry wins.

## Trust model (LOCKED)

- **Passwordless, human-present, device-bound.** No accounts, no passwords; the
  **passkey is the identity**. A human is physically present and performs a
  passkey gesture (biometric / PIN) to authorize **each** token mint.
- **Not unattended.** WebAuthn requires a user gesture every time, by design, so
  fully automated / agent-driven minting is explicitly out of scope for v0.1.
- **The RSA PEM never exists in plaintext on any server.** It is stored
  encrypted and decrypted only on the device, using a symmetric key derived from
  the passkey via the **WebAuthn PRF extension** (CTAP2 `hmac-secret`).

### Hard technical facts that shaped this

1. A WebAuthn passkey **cannot** sign the GitHub App JWT directly: assertions
   sign `authenticatorData ‖ SHA-256(clientDataJSON)` (not an arbitrary
   payload), and GitHub App JWTs require **RS256** while passkeys are **ES256**.
   The passkey and the RSA key are necessarily two different keys.
2. The passkey's role is therefore to **gate and unlock** the RSA PEM (via PRF →
   AES key → decrypt), not to be the signing key.
3. PRF support (2026): iOS/iPadOS 18+ Safari, Android Chrome (Credential
   Manager), desktop Chrome/Edge with platform authenticators & most security
   keys. Broad but not universal — a fallback path is needed.

### Consequence for the existing scaffold

- `api/src/providers/github-app.ts` (server-side mint) and the
  `GITHUB_APP_PRIVATE_KEY` Wrangler secret **must change** — the Worker can no
  longer hold the plaintext PEM. JWT signing moves off the Worker.

## Three-actor model (LOCKED — WI is core to v0.1)

v0.1 spans three actors:

- **Device (H)** — handheld browser/PWA. Holds the passkey + PRF-encrypted PEM
  (IndexedDB). The human **approver**. Also performs the GitHub exchange.
- **Workload Identity (WI)** — the consumer that actually uses the token (LLM
  agent / shared-PC git client). Holds a **per-WI symmetric secret (PSK)**,
  generated on H at registration and baked into its `paranoiac` script. (Early
  drafts used an asymmetric keypair; the locked design is the PSK — see fork M.)
- **Worker (W)** — **blind** relay + metadata audit. Holds nothing secret; sees
  only ciphertext + routing/audit metadata.

The PSK does two jobs (via distinct HKDF subkeys): (1) **HMAC** its request so H
can verify it came from an authorized WI; (2) **AES-256-CBC + HMAC** the granted
token so only that WI can decrypt it.

End-to-end flow:

```
WI:  build {owner,repo,perms,requestId,issuedAt}, HMAC w/ k_auth ──► W (queue) ──WebPush──► H
H:   verify req HMAC → human taps passkey → PRF → decrypt vault (PEM + PSKs)
H:   sign ≤2min app-JWT → GET /repos/{o}/{r}/installation → POST .../access_tokens (direct to GitHub)
H:   encrypt-then-MAC {ghs_…, expiresAt} to the PSK ──► W (relay + audit: WI, scope, outcome — NOT token) ──► WI
WI:  verify tag, decrypt → use ghs_… token
```

Key safety property: **the WI never receives the app-JWT** (which is
mint-capable for the App's whole footprint) — only the narrowly-scoped `ghs_…`.

## Open forks (decision tree)

- ✅ **A. Signing/exchange split** — LOCKED (revised): H signs **and** exchanges;
  W is a blind relay. See Resolved.
- ✅ **B. Blob storage** — LOCKED: browser-only (IndexedDB). Worker stores no secret.
- ✅ **C. Enrollment flow** — LOCKED (recommendation), see Resolved.
- ✅ **D. Passkey/device model** — LOCKED by B: each device enrolls independently.
- ✅ **E. PRF salt & PEM-at-rest crypto** — LOCKED (recommendation), see Resolved.
- ✅ **F. Client surface** — H = webui/PWA. WI client = generated bash script (G).
- ✅ **G. WI client form factor** — LOCKED: a generated bash `paranoiac` script. See Resolved.
- ✅ **H. Installation resolution & token scope** — LOCKED, see Resolved.
- ✅ **I. Audit log** — LOCKED (recommendation), see Resolved.
- ✅ **J. PRF-unsupported fallback** — LOCKED: block enrollment + guidance; no password fallback.
- ✅ **K/L. Registration & relay transport** — LOCKED (recommendation), see Resolved.
- ✅ **M. WI crypto** — LOCKED: symmetric per-WI PSK; HMAC auth + AES-256-CBC +
  HMAC (encrypt-then-MAC), bash+openssl. See Resolved §M.
- ✅ **N. Per-WI scope binding** — LOCKED: none. Any registered WI may request any
  scope; the human's per-request approval tap is the only gate.

## Resolved decisions

### G. WI client form factor

- The WI client is a **bash `paranoiac` script generated by the webui (H)** when
  a new WI is registered & approved (a passkey tap is needed to unlock H's vault
  and add the WI). The user downloads it onto the WI box.
- It embeds `{ wi_id, psk, worker_url }` and exposes subcommands, e.g.
  `paranoiac request-github-token --owner O --repo R [--perm contents=read …]`.
- Dependencies: bash + `openssl` + `curl` (+ `jq` likely). No npm/daemon.
- The git-credential-helper shape (README goal) is a thin later wrapper around
  `request-github-token`; not required for v0.1.

### M. WI crypto — symmetric PSK (REVISED — CBC+HMAC, openssl-native)

- Per-WI **shared secret (PSK)**, 32 bytes, base64url, generated on H, baked into
  the script. Three HKDF-SHA256 subkeys (salt `""`, distinct info labels) — see
  `CRYPTO` in `shared/src/index.ts`:
  `k_auth` (request MAC), `k_enc` (AES-256-CBC), `k_mac` (response tag).
  - **Request authenticity:** the request body is base64url-encoded to a
    `payload` string; `mac = HMAC-SHA256(k_auth, payload)`. MAC'ing the base64
    text avoids any canonical-JSON dependency across bash/JS. H re-verifies over
    the verbatim `payload` before showing the human.
  - **Token confidentiality from W (encrypt-then-MAC):** `openssl` CLI cannot do
    AES-GCM, so v0.1 uses **AES-256-CBC + HMAC-SHA256**:
    `ciphertext = AES-256-CBC(k_enc, iv, plaintext)`,
    `tag = HMAC(k_mac, "${iv}.${ciphertext}.${requestId}.${wiId}")`. The
    `requestId/wiId` in the tag bind the response to the request (GCM-AAD's role).
    WI verifies `tag` _before_ decrypting.
  - **Interop verified:** WebCrypto (H) and openssl 3.x (WI) produce identical
    HKDF/HMAC and round-trip CBC. Proven end-to-end by `make test-cli`
    (`cli/test/roundtrip.sh` runs the real bash client against a WebCrypto broker).
- W cannot verify requests (no PSK) ⇒ residual risk is queue spam to W / push
  spam attempts; mitigated by H dropping bad-HMAC requests + W rate limits.
- **H-side storage:** a single **PRF-encrypted vault** in IndexedDB =
  `{ pem, app_id, wis: [ {wi_id, psk, label, scope?} ] }`. One passkey tap
  decrypts the whole vault per mint.
- **WI-side storage:** PSK sits in plaintext in the script on the WI box —
  accepted exposure (compromise ⇒ can request tokens, still tap-gated, and read
  tokens addressed to that WI).

### Registration / relay sketch (forks K & L — provisional)

1. H: "Add WI" → name it → generate `wi_id` + `psk` → passkey tap unlocks vault,
   add `{wi_id, psk, label}` → register `{wi_id, push_subscription}` with W →
   emit `paranoiac` script for download.
2. WI: `paranoiac request-github-token …` → build req, HMAC with psk → POST to W.
3. W: store pending req under `wi_id`, WebPush → H. (W can't verify; just routes.)
4. H: pull pending req → verify HMAC → human approves w/ passkey → decrypt vault
   → sign app-JWT → exchange at GitHub → encrypt-then-MAC token under psk-derived
   keys (AES-256-CBC + HMAC) → POST ciphertext to W (+ audit metadata).
5. WI: poll W for response → decrypt → print/use token. W deletes after delivery/TTL.

### C. Enrollment flow (recommendation)

1. On H webui, user pastes/uploads the GitHub App `.pem` + enters `app_id`.
2. If the key is PKCS#1 (`BEGIN RSA PRIVATE KEY`), convert to PKCS#8 in-browser
   (Web Crypto `importKey` needs PKCS#8) — small JS routine or WebCrypto import path.
3. Create a passkey via `navigator.credentials.create` with the **PRF extension**
   requested, `userVerification: "required"`, discoverable credential. Abort with
   guidance if PRF is unsupported (fork J).
4. Assert with PRF + the install salt → PRF output → HKDF → AES-256-GCM key.
5. AES-GCM-encrypt the vault `{ pem(PKCS#8), app_id, wis: [] }`; store
   `{ ciphertext, iv, salt, credentialId }` in IndexedDB. Raw `.pem` is discarded
   from memory after encryption.

### E. PRF salt & PEM-at-rest crypto (recommendation)

- PRF eval salt: a fixed app-scoped constant (e.g. `"paranoiac:vault:v1"`).
- A random per-install `salt` (32 B, non-secret) stored in IndexedDB feeds HKDF-
  SHA256(PRF_output, salt) → 256-bit AES-GCM key. Fresh random IV per encrypt.
- Vault is re-encrypted (new IV) on every write (e.g. adding a WI).

### I. Audit log (recommendation)

- Reuse the existing `audit_log` table, repurposed for the relay:
  `caller` → `wi_id` (+ label), `scope` → JSON `{owner, repo, permissions}`,
  `outcome` ∈ `issued | denied | error`, `detail` for error text. Add a
  `request_id`.
- H reports the final outcome to W (incl. **denied**), so denials are audited.
- **The token value is never logged** (W never sees it anyway).
- Audit viewer UI (in scope) reads this table; rows carry no secret material.

### K/L. Registration & relay transport (recommendation)

- **Registration:** H generates `wi_id` + `psk`, adds to vault (passkey tap),
  registers `{wi_id, push_subscription, label}` with W, emits the `paranoiac`
  script. W accepts registrations unauthenticated (no H account); abuse is bounded
  by H-side HMAC verification + W rate limits.
- **Relay:** W holds a per-`wi_id` short-lived pending-request slot (TTL ~5 min).
  WI submits request → W stores + WebPush to H → H processes → H POSTs encrypted
  response → WI retrieves (short-poll or long-poll, ~5 min budget) → W deletes.
- **Request/response are correlated by `request_id`; W enforces single-use + TTL.**

### B. Replay & request freshness (LOCKED)

Replay defense = **TLS-to-W + a timestamp window.** No H-side dedup / single-use
(decided against — see trade-off below).

- **Signed request** (WI → W → H), HMAC over the whole canonical body:
  ```
  { wi_id, request_id (uuid, correlation only), issued_at (unix s),
    provider: "github-app", owner, repo, permissions }
  mac = HMAC-SHA256(k_auth, canonical_json(body))
  ```
- **H validation:** mac valid → `issued_at` within **[now−5min, now+60s]**.
  Window aligned with W's queue TTL (~5 min). All requests reach W over HTTPS.
- **`request_id` is a correlation id only** — used to match the response to the
  request; **not** enforced single-use, no dedup set.
- **Accepted trade-off:** a WI retry or a W re-push within the 5-min window will
  prompt the human twice and mint two tokens. Not a leak (each is short-lived,
  scoped, human-approved) — a minor UX wart consciously accepted for simplicity.
- **Residual:** a malicious/breached W can replay a request within the 5-min
  window (TLS can't help — W is the endpoint). Bounded by the window.
- **Encrypted response** (H → W → WI):
  ```
  ct = AES-256-GCM(k_enc, iv, {token, expiresAt, request_id}, aad = request_id‖wi_id)
  { wi_id, request_id, iv, ct }
  ```
  WI accepts only if `request_id` matches its outstanding request and the GCM
  tag verifies; replayed/foreign/expired blobs are rejected.
- **Key separation:** `k_auth` and `k_enc` are **HKDF subkeys of the PSK** with
  distinct info labels — no key reuse across HMAC and AEAD.
- **Scope integrity:** the request HMAC covers `owner/repo/permissions`, so W
  (which can read that metadata) cannot alter it without breaking the MAC.

### A. Compromised-WI threat & revocation (LOCKED)

- **Threat:** the PSK is cleartext in the `paranoiac` script on the WI box. A
  compromised WI can craft valid-HMAC requests and decrypt tokens granted to it
  — bounded only by the human's per-request judgment at approval (fork N).
- **Revocation (v0.1, future-only):** H "revoke WI" action removes
  `{wi_id, psk}` from the vault. This is **authoritative** — H can no longer
  verify that WI's HMAC, so all future requests fail and are dropped, regardless
  of W. Best-effort deregister at W (free the push slot).
- **Already-issued tokens are NOT killed** — they expire on GitHub's ≤1 h TTL.
  (Killing live tokens via `DELETE /installation/token` deferred to v0.2; would
  require H to track issued tokens, which it currently keeps none of.)
- Requires a **minimal WI list / management view** on H (list, label, revoke).

### C. W visibility & the approval moment (LOCKED)

- **W sees request metadata in cleartext** — `wi_id`/label, `owner/repo`,
  `permissions`, timestamps, outcomes (it audits them). No secrets (no PEM,
  app-JWT, PSK, or token). Accepted: it's your own Worker and it's what makes
  audit useful. Whoever breaches W learns repo names / permission patterns /
  timing, nothing mint-capable.
- **The human is the semantic gate.** HMAC-valid only proves "something holding
  this WI's PSK sent this" (the real workload _or_ an attacker on that box). So
  the approval screen must support a real yes/no judgment.
- **Request carries an optional human-readable `reason`** (inside the HMAC).
- **Approval screen shows:** WI label, `owner/repo`, `permissions`, `issued_at`,
  `reason`, the **source IP W observed**, **and the WI's recent request history**
  (last N rows for this `wi_id`, fetched from W's audit log) for anomaly spotting.
  - Caveat: history + IP are **W-asserted**; a malicious W could omit/forge them.
    Strong signal under an honest W, not a cryptographic guarantee.

### Small operational items (recommendations)

- **Push is best-effort:** the PWA must also show a **pending-requests list** on
  open, so a missed/throttled WebPush doesn't strand a request (WI times out at
  5 min regardless).
- **Stable PWA origin:** passkeys are bound to the webui's origin (WebAuthn RP
  ID). The webui needs a fixed domain; changing it invalidates enrolled passkeys.
- **Script transfer:** the `paranoiac` script (carrying the PSK) is downloaded
  over HTTPS from the PWA and transferred to the WI box by the user (scp etc.);
  treat it like any credential file.

### Relay auth — H↔W pull-token (LOCKED)

H has no account, but must authenticate to W to pull its pending requests, post
outcomes, and read audit. So `POST /wi/register` issues an opaque **pull-token**
(returned once; W stores only its SHA-256 hash). H keeps it in the vault and
sends it as `Authorization: Bearer` on `/pending`, `/outcome`, `/wi/revoke`,
`/audit`. It is a **routing credential, not mint-capable** — same category as
the VAPID key. The WI never receives it (the WI authenticates via its request
HMAC, which only H verifies). `/request` (WI→W) and `/response` (WI←W) need no
pull-token: the request HMAC and the unguessable `requestId` are the gates, and
the response payload is encrypt-then-MAC (AES-256-CBC + HMAC) to the PSK.

### Worker endpoints (IMPLEMENTED — `api/src/index.ts`)

| Endpoint            | Actor | Auth                 | Purpose                                                |
| ------------------- | ----- | -------------------- | ------------------------------------------------------ |
| `POST /wi/register` | H     | —                    | register WI, store push sub, return pull-token         |
| `POST /wi/revoke`   | H     | pull-token           | revoke WI + drop its pending                           |
| `POST /request`     | WI    | HMAC (by H)          | submit signed request; coarse freshness gate; tickle H |
| `GET /pending`      | H     | pull-token           | fetch pending requests for a wiId (+ prune)            |
| `POST /outcome`     | H     | pull-token           | stash encrypted outcome + write audit + clear pending  |
| `GET /response`     | WI    | requestId capability | poll outcome (202 until ready)                         |
| `GET /audit`        | H     | pull-token           | recent audit rows (also feeds approval-screen history) |

D1 schema (`api/src/db/schema.ts`, migration `drizzle/0000_*.sql`):
`wi_registrations`, `pending_requests`, `responses`, `audit_log` — none hold
mint-capable material. Tests cover the pre-DB validation/auth layer (7/7).

### NOTED EXCEPTION — W holds a VAPID key

- WebPush requires W to hold a **VAPID private key** to sign push messages. This
  is operational (push auth), unrelated to tokens/PEM, but it is technically a
  secret on W — a small dent in "W holds nothing secret." Accepted for v0.1
  because it cannot mint or decrypt anything. (Alternative: drop push, have H
  poll W when open — worse UX on a phone.)

## Impact on the existing scaffold

The current foundation assumes a server-side broker (Worker holds the PEM and
mints). The device-bound, blind-relay model changes most of it:

- **`api/` (Worker → blind relay):**
  - **Remove** server-side minting: `src/providers/github-app.ts` mint logic and
    the `Provider.mint()` shape no longer apply server-side.
  - **Remove** `GITHUB_APP_ID` / `GITHUB_APP_PRIVATE_KEY` from `env.d.ts`,
    `wrangler.toml`, `.dev.vars`. W holds no GitHub secret.
  - **Add** relay endpoints: WI registration, request submit (WI→W), pending
    fetch + outcome post (H↔W), response fetch (WI←W), WebPush send (+ VAPID).
  - **Add** VAPID keypair config (the one accepted operational secret).
  - **Keep & adapt** D1 `audit_log` (see Resolved I).
- **`shared/` (schemas):** ✅ DONE — `githubAppTokenRequestSchema` (`{owner,repo}`)
  replaced with the **relay protocol** schemas in `shared/src/index.ts`:
  `signedTokenRequestSchema` (HMAC body + mac), `scopeSchema` (provider union),
  `wiRegistrationSchema` / `wiDeregistrationSchema`, `pendingRequestSchema`,
  `encryptedResponseSchema` + `grantedTokenSchema`, `requestOutcomeSchema`
  (issued/denied/error), `auditEntrySchema`. 8/8 tests pass; typecheck clean.
  (`api/` no longer compiles against these until the relay rewrite below — that
  breakage is expected and confined to the 3 files slated for replacement.)
- **`webui/` (H — the heavy new surface):**
  - ✅ **Crypto core** (`src/lib/crypto.ts`): vault AES-GCM, HKDF subkeys,
    request-MAC verify, CBC+HMAC response seal/open, PKCS#1→PKCS#8 + RS256 JWT.
  - ✅ **Orchestration** (`src/lib/{github,flow,relay}.ts`): `mintInstallationToken`
    (app-JWT → install lookup → access-token), `approveRequest`/`denyRequest`,
    `generateWi`, `renderScript`, `RelayClient`. All with injectable `fetch`;
    16 unit tests (incl. approve→seal→WI-open round-trip).
  - ✅ **Device layer built (typechecks + bundles; runtime needs a real device):**
    - `src/lib/webauthn.ts` — PRF enroll/assert (refuses if PRF absent, fork J).
    - `src/lib/store.ts` — IndexedDB vault persistence.
    - `src/lib/session.ts` — enroll/unlock/updateVault (keeps the AES key in
      memory so adding/revoking a WI needs no extra tap).
    - `src/lib/push.ts` + `public/sw.js` + `manifest.webmanifest` — WebPush
      tickle + PWA; W serves the VAPID key at `GET /push/key`.
    - `src/app.tsx` + `src/views/{Enroll,Approvals,Workloads,Audit}.tsx` — the
      full UI, wired to the tested orchestration lib.
  - ⬜ **Still requires a real device / GitHub App / HTTPS origin to verify
    end-to-end** (passkey ceremony, real mint, push delivery). Not exercisable
    headlessly; the e2e (`webui/test/e2e`) would need a virtual authenticator.
- **`cli/` ✅ DONE** — `cli/paranoiac` is the bash WI client (template; the webui
  fills `WI_ID`/`PSK`/`WORKER_URL`). Implements `request-github-token`
  (build+sign request → submit → poll → verify tag → CBC-decrypt → print token).
  Deps: bash, openssl ≥3, curl, jq. Interop test: `cli/test/roundtrip.sh`
  (`make test-cli`).

## Open questions deferred past v0.1

- git-credential-helper wrapper around `paranoiac request-github-token`.
- Multi-device / vault sync (currently re-enroll per device).
- Per-WI scope allowlists (fork N said no for now).
- Additional providers; YAML/static secret sources.

### A. Signing / exchange split (REVISED — W is blind)

- **The device (H) both signs the app-JWT AND performs the GitHub exchange.**
  The Worker is a **blind relay**: it never sees the PEM, the app-JWT, or the
  plaintext token. CORS is confirmed open on GitHub's API (`access-control-
  allow-origin: *` for both the installation-lookup and access-tokens
  endpoints), so a browser can call GitHub directly.
- On H: passkey + PRF → AES key → decrypt PEM → sign **short-TTL (≤1–2 min)**
  app-JWT (RS256, Web Crypto) → `GET /repos/{o}/{r}/installation` →
  `POST /app/installations/{id}/access_tokens` → encrypt-then-MAC
  `{ghs_…, expiresAt}` to the WI's PSK → hand ciphertext to W for relay.
- Implications:
  - `GITHUB_APP_PRIVATE_KEY` Wrangler secret is **removed**; the Worker holds no
    secret.
  - `api/src/providers/github-app.ts` (server-side mint) is **removed/repurposed**
    — the GitHub flow now lives in the webui (H). The Worker's provider concept
    becomes a relay/audit concern, not a minting one.
  - `tokenRequestSchema` in `shared/` is redefined around the WI relay protocol
    (signed request, encrypted response), not `{owner, repo}` server minting.
  - The app-JWT is mint-capable for the App's whole footprint during its life ⇒
    minimal TTL, and it **never leaves H**.

### B. Blob storage — browser-only (IndexedDB)

- Worker stores **no** secret material (not even ciphertext). D1 is retained
  only for the audit log.

### D. Device model — independent per device

- Each device/browser enrolls on its own: its own passkey, its own
  PRF-encrypted PEM copy in IndexedDB. No server-side blob, no cross-device key
  wrapping. Recovery from device loss / cleared storage = **re-enroll** from the
  original `.pem`.

### H. Installation resolution & minted-token scope

- **Installation:** Worker calls `GET /repos/{owner}/{repo}/installation` with
  the app-JWT to get the installation id at mint time (no pre-configured id).
- **Repositories:** token scoped to the single requested `owner/repo`.
- **Permissions:** request carries an optional `permissions` map; **default
  `{ contents: "read" }`** when omitted. Worker passes it through to
  `POST /app/installations/{id}/access_tokens`.
