# Tailnet deployment guide

Run the paranoiac relay and device UI on one host in your tailnet. Approve token
requests from your own devices. Dev containers run the `paranoiac` agent
(`workload-agent/paranoiac`) to enroll once and then request scoped GitHub tokens.

Nothing here is deployed to Cloudflare. The relay runs locally under
`wrangler dev`, and the UI runs under the Vite dev server.

## Topology

```mermaid
flowchart LR
  subgraph host[Host machine]
    api["api: wrangler dev :8787"]
    vite["webui: vite dev :5173"]
    serve["tailscale serve :443 https"]
    vite -- "proxies /request, /pending, /enroll, ... " --> api
    serve --> vite
  end
  device["Your device (browser, passkey)"]
  wi["Dev container (paranoiac)"]
  gh["api.github.com"]
  device -- "https://HOST.TAILNET.ts.net" --> serve
  wi -- "https://HOST.TAILNET.ts.net" --> serve
  device -- "mints token (on device)" --> gh
```

Only the device UI talks to GitHub. The relay sees ciphertext and routing metadata.

## 0. Prerequisites

- **Tailscale** on the host, on each approving device, and on whatever
  reaches the relay from containers.
- **MagicDNS and HTTPS certificates** enabled in the Tailscale admin console
  (DNS page). `tailscale serve` won't provision a certificate without them.
  ([Tailscale: enabling HTTPS](https://tailscale.com/docs/how-to/set-up-https-certificates))
- **Node.js ≥ 20** and **pnpm 9.15.0** (`corepack enable`, per `AGENTS.md`).
- **A GitHub App** (section 1).

## 1. Create the GitHub App

1. GitHub → Settings → Developer settings → GitHub Apps → New GitHub App.
2. Disable the webhook (the relay doesn't receive GitHub events).
3. Set **repository permissions** to the maximum you will ever allow a token
   to request. A minted token can only be a subset of these. For git push,
   `Contents: Read & write`. For reads, `Contents: Read-only`.
4. Create the app, then note the **App ID** (number at the top of the app page).
5. **Generate a private key**. This downloads a `.pem`. Keep it out of the repo.
6. **Install the app** on each owner/repo you want to grant. The device looks
   up `GET /repos/{owner}/{repo}/installation` (`key-provider/src/providers/github-app.ts`), so
   a repo that isn't in the installation returns 404.

## 2. One-time host setup

```sh
cd /path/to/paranoiac
corepack enable
pnpm install
pnpm --filter @paranoiac/api db:migrate:local   # local D1 schema
```

Create `api/.dev.vars` (gitignored) with the VAPID keypair for WebPush
tickles. Without it, push is silently skipped and you must keep the device UI
open to see requests:

```sh
npx -y web-push@3 generate-vapid-keys --json   # copy into api/.dev.vars
```

```
VAPID_PUBLIC_KEY="…"
VAPID_PRIVATE_KEY="…"
```

Don't regenerate this file on a host that already has devices subscribed:
push subscriptions made with the old public key stop working, and each device
must re-subscribe.

## 3. Start the stack

Run these on the host. Use three terminals, or background them.

```sh
pnpm dev:api                 # relay on http://localhost:8787
pnpm dev:webui               # UI on http://localhost:5173 (proxies relay paths to :8787)
tailscale serve --bg 5173    # https://HOST.TAILNET.ts.net -> 127.0.0.1:5173
tailscale serve status       # shows the public tailnet URL
```

- Open the `https://…ts.net` URL, not `localhost` or the `100.x` IP. Passkeys
  need a secure context and are bound to the hostname
  (`webui/src/lib/webauthn.ts`).
- `vite.config.ts` allows `*.ts.net` Host headers (`server.allowedHosts`).
  Vite returns 403 for any other host.
- Keep `pnpm dev:webui`, not `vite preview`. Preview has no proxy for the
  relay paths, so requests would fail.
- `tailscale serve --bg` survives reboots. The two dev servers do not. Restart
  them after a reboot.
- To stop serving: `tailscale serve reset` (clears all Serve config on this
  node).

Smoke test from any tailnet device:

```sh
curl -s https://HOST.TAILNET.ts.net/push/key
# -> {"publicKey":"B…"}   (empty string if VAPID is not configured)
```

## 4. Enroll the approving device (once per browser)

1. Open `https://HOST.TAILNET.ts.net` in the browser or PWA you'll approve from.
2. Enter the **GitHub App ID** and paste the **full `.pem` contents**.
3. Click **Create passkey & encrypt** and complete the passkey prompt.

The device also generates its provider identity and registers it with the relay.
The PEM is encrypted under the passkey into IndexedDB for that origin, together
with the provider identity, pull-token and enrolled consumers. It is
never sent to the relay. Browser storage is per origin, so an enrollment on
`localhost` does not carry over to the `ts.net` URL. Losing browser storage
means enrolling again from the `.pem`.

Afterwards, click **Unlock with passkey** at the start of each session to
approve requests.

## 5. Enroll a consumer

Consumers enroll themselves; you approve on the device.

1. Open the **Consumers** tab: it shows the exact command, including this
   provider's id:
   `paranoiac register --relay https://HOST.TAILNET.ts.net --provider PROVIDER_ID --label NAME`
2. Run it on the consumer. It prints a **fingerprint** and waits.
3. **Inbox** tab → the enrollment shows a fingerprint. Approve **only if it is the
   same one** the consumer printed.

The PSK is agreed over X25519 and never sent through the relay; the consumer
stores it in `~/.config/paranoiac/identity.json` (mode 0600). Treat that file as
a credential. To retire a consumer, **Revoke** it in the Consumers tab.

## 6. Set up a dev container

Requirements inside the container:

| Tool          | Why                       | Notes                                              |
| ------------- | ------------------------- | -------------------------------------------------- |
| python ≥ 3.11 | runs `paranoiac`          | stdlib only, nothing to `pip install`              |
| openssl ≥ 1.1.1 | X25519 key agreement    | only used during `register`; secrets go over pipes |
| git           | credential helper, `gh`   | optional                                           |

Check with `python3 --version && openssl version`; `paranoiac status` checks that X25519 works.

Network: the container must reach `https://HOST.TAILNET.ts.net`. A plain
Docker container doesn't see the host's tailnet. Options:

- Run `tailscaled` inside the container, with `--cap-add=NET_ADMIN --device=/dev/net/tun`
  and an auth key. Recommended for Docker Desktop on macOS.
- Use a Tailscale sidecar container and share its network namespace.
- On a Linux host that is a tailnet node, host networking may be enough.

I have not tested these container options. Verify with
`curl -s https://HOST.TAILNET.ts.net/push/key` from inside the container.

Install `paranoiac` (a single file: copy `workload-agent/paranoiac` into the container), register, and wire up git:

```sh
python3 paranoiac install              # -> ~/.local/bin/paranoiac (put that dir on PATH)
paranoiac register --relay https://HOST.TAILNET.ts.net --provider PROVIDER_ID --label devcontainer-api
paranoiac alias --install-all          # gh + paranoiac-git-cred symlinks (it prints, never runs, the git config)
git config --global credential.https://github.com.useHttpPath true
git config --global credential.https://github.com.helper 'cache --timeout=3000'
git config --global --add credential.https://github.com.helper '!paranoiac git-cred'
paranoiac status                       # shows what is in effect and warns about problems
```

With the `gh` alias ahead of the real gh on PATH, `gh` works out the repo from `PARANOIAC_REPO` or the clone's `origin` remote, sets `GH_TOKEN` (cached 0600 until 5 min before expiry) and execs the real gh with the original args. It knows nothing about gh's commands or flags: outside a clone, or with `GH_TOKEN` already set, it just execs gh.

The helper always asks for `contents=write`, since git passes it no flags.
`credential.useHttpPath` is required so the helper gets the `owner/repo` path
and scopes the token to one repo.

## 7. First request (smoke test)

From the container:

```sh
paranoiac token --owner OWNER --repo REPO --perm contents=read --reason "smoke test"
```

The command prints `paranoiac: request … submitted; awaiting approval…` and polls
every 2 s for up to 300 s.

On the device: **Inbox** → **Approve** (a passkey prompt follows). The
token prints to stdout, and the script reports its expiry on stderr.

Then confirm git works:

```sh
git ls-remote https://github.com/OWNER/REPO.git
```

Approval requires the device UI to be open and unlocked. Push nudges arrive
only when VAPID and the device subscription are both set up.

## 8. Day-to-day

- Each token request is one approval and one passkey tap.
- **Audit** tab lists every request and outcome.
- The host must be awake with both dev servers running. Otherwise requests
  time out after 300 s.
- Restrict access with a Tailscale ACL so only your devices and the
  containers' tag can reach host port 443.

## 9. Troubleshooting

| Symptom                                                         | Cause                                                   | Fix                                                 |
| --------------------------------------------------------------- | ------------------------------------------------------- | --------------------------------------------------- |
| `403 Blocked request … not allowed`                             | Host header is not `*.ts.net`                           | Use the `tailscale serve` URL; check `allowedHosts` |
| Passkey prompt never appears; `navigator.credentials` undefined | Not a secure context                                    | Open the `https://…ts.net` URL                      |
| Passkey not found after URL change                              | Passkeys are bound to the hostname                      | Enroll again from the `.pem` on the new URL         |
| `installation lookup failed (404)`                              | App not installed on that repo                          | Install the app on the repo                         |
| `openssl … failed` during `register`                            | openssl missing or without X25519                       | `paranoiac status`; install openssl                 |
| `identity … is from the old cmiw client`                        | Identity from the retired bash client                   | `paranoiac register --force` again                  |
| `timed out waiting for approval`                                | Device offline, UI not open, or no push                 | Open the UI, unlock, check VAPID                    |
| `unknown consumer` in the device UI, request hidden             | Consumer was revoked, or enrolled with another provider | Enroll again                                        |
| `response tag mismatch — refusing to decrypt`                   | `identity.json` PSK doesn't match the provider's        | `paranoiac register --force` again                         |
| `Stale request` (400)                                           | Container clock skew                                    | Sync the container clock                            |
| `500` from the UI origin on `/request` etc.                     | Relay not running                                       | Start `pnpm dev:api`                                |

## Security notes

- The consumer PSK in `identity.json` is a bearer credential for _requesting_
  tokens. A token still needs your passkey approval, but treat the file as a secret.
- `/request` is open to anyone who can reach the relay. It does not verify the
  request MAC; the device does. Anyone on the tailnet who knows a `consumerId` can
  flood its approval queue. Limit reach with Tailscale ACLs.
- Relay audit IPs come from `cf-connecting-ip`, which is empty outside
  Cloudflare. Don't rely on audit IP fields here.
