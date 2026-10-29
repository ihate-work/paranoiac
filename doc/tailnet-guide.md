# Tailnet deployment guide

Run the paranoiac relay and device UI on one host in your tailnet. Approve token
requests from your own devices. Give dev containers a generated `paranoiac`
client script that requests scoped GitHub tokens.

Nothing here is deployed to Cloudflare. The relay runs locally under
`wrangler dev`, and the UI runs under the Vite dev server.

## Topology

```mermaid
flowchart LR
  subgraph host[Host machine]
    api["api: wrangler dev :8787"]
    vite["webui: vite dev :5173"]
    serve["tailscale serve :443 https"]
    vite -- "proxies /request, /pending, ... " --> api
    serve --> vite
  end
  device["Your device (browser, passkey)"]
  wi["Dev container (paranoiac script)"]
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
   up `GET /repos/{owner}/{repo}/installation` (`webui/src/lib/github.ts`), so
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

The PEM is encrypted under the passkey into IndexedDB for that origin. It is
never sent to the relay. Browser storage is per origin, so an enrollment on
`localhost` does not carry over to the `ts.net` URL. Losing browser storage
means enrolling again from the `.pem`.

Afterwards, click **Unlock with passkey** at the start of each session to
approve requests.

## 5. Register a workload

1. **Workloads** tab → enter a label (for example `devcontainer-api`) →
   **Add workload**.
2. Click **Script** to download the `paranoiac` client.

The downloaded script embeds the workload's `wiId`, its PSK (shared secret),
and the `WORKER_URL` = the origin you opened. Treat it as a credential:

- Install it with mode `0700`. Don't commit it or bake it into an image.
- To retire it, **Revoke** the workload in the same table.

## 6. Set up a dev container

Requirements inside the container:

| Tool | Why | Notes |
| --- | --- | --- |
| bash | runs the script | |
| openssl ≥ 3.0 | `openssl kdf` (HKDF) | Ubuntu 20.04 and Debian bullseye ship 1.1.1 and will fail |
| curl | relay HTTP | |
| jq | JSON | often missing from slim images |
| xxd | hex encoding | `vim-common` on Debian; package name varies by distro |

Check with `command -v openssl curl jq xxd`.

Network: the container must reach `https://HOST.TAILNET.ts.net`. A plain
Docker container doesn't see the host's tailnet. Options:

- Run `tailscaled` inside the container, with `--cap-add=NET_ADMIN --device=/dev/net/tun`
  and an auth key. Recommended for Docker Desktop on macOS.
- Use a Tailscale sidecar container and share its network namespace.
- On a Linux host that is a tailnet node, host networking may be enough.

I have not tested these container options. Verify with
`curl -s https://HOST.TAILNET.ts.net/push/key` from inside the container.

Install the script and wire up git:

```sh
install -m 0700 /run/secrets/paranoiac /usr/local/bin/paranoiac   # secret mounted at runtime

git config --global credential.useHttpPath true
git config --global credential.helper '!paranoiac git-credential'                 # read (contents=read by default)
# or, for push:
git config --global credential.helper '!paranoiac git-credential --perm contents=write'
```

`credential.useHttpPath` is required so the helper gets the `owner/repo` path
and scopes the token to one repo.

## 7. First request (smoke test)

From the container:

```sh
paranoiac request-github-token --owner OWNER --repo REPO --perm contents=read --reason "smoke test"
```

The command prints `paranoiac: request … submitted; awaiting approval…` and polls
every 2 s for up to 300 s.

On the device: **Approvals** → **Approve** (a passkey prompt follows). The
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

| Symptom | Cause | Fix |
| --- | --- | --- |
| `403 Blocked request … not allowed` | Host header is not `*.ts.net` | Use the `tailscale serve` URL; check `allowedHosts` |
| Passkey prompt never appears; `navigator.credentials` undefined | Not a secure context | Open the `https://…ts.net` URL |
| Passkey not found after URL change | Passkeys are bound to the hostname | Enroll again from the `.pem` on the new URL |
| `installation lookup failed (404)` | App not installed on that repo | Install the app on the repo |
| `openssl: kdf` error / script fails early | OpenSSL < 3.0 | Use an image with OpenSSL ≥ 3 |
| `missing dependency: xxd` / `jq` | Tool not installed | Install it in the image |
| `timed out waiting for approval` | Device offline, UI not open, or no push | Open the UI, unlock, check VAPID |
| `Unknown or revoked workload identity` (404) | Workload revoked or script from a deleted workload | Download a new script |
| `response tag mismatch — refusing to decrypt` | Script PSK doesn't match the workload | Re-download the script for that workload |
| `Stale request` (400) | Container clock skew | Sync the container clock |
| `500` from the UI origin on `/request` etc. | Relay not running | Start `pnpm dev:api` |

## Security notes

- The workload PSK is a bearer credential for *requesting* tokens. A token
  still needs your passkey approval, but treat the script as a secret.
- `/request` is open to anyone who can reach the relay. It does not verify the
  request MAC; the device does. Anyone on the tailnet who knows a `wiId` can
  flood its approval queue. Limit reach with Tailscale ACLs.
- Relay audit IPs come from `cf-connecting-ip`, which is empty outside
  Cloudflare. Don't rely on audit IP fields here.
