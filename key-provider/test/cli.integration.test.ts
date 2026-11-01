/**
 * Full-stack check of the cross-language contract. Real pieces:
 *   - W: the actual Hono app on a real local D1 (miniflare), real migration
 *   - provider: the real Daemon (long-polling W), real state/config files
 *   - consumer: the actual `workload-agent/paranoiac` (Python; openssl X25519, pure-Python AES)
 * Fake piece: GitHub — but one that verifies the RS256 app-JWT signature.
 * This replaces the old mock-broker round-trip (`make test-cli`).
 */
import { serve } from "@hono/node-server";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, test } from "vitest";
import { getPlatformProxy } from "wrangler";
import app from "../../api/src/index";
import { fingerprint, generateProviderIdentity, ProviderRelay } from "../src";
import { ConfigSource, Daemon, ensureRegistered, type Item, StateStore } from "../src/node";
import { fakeGithub, genRsa } from "./helpers";

const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, "../../workload-agent/paranoiac");

const closers: Array<() => unknown> = [];
afterAll(async () => {
  for (const c of closers.reverse()) await c();
});

const listen = (server: Server) =>
  new Promise<number>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port))
  );

async function startRelay() {
  const proxy = await getPlatformProxy<Env>({
    configPath: join(here, "../../api/wrangler.toml"),
    persist: false,
  });
  closers.push(proxy.dispose);
  const mdir = join(here, "../../api/drizzle");
  const { readdirSync } = await import("node:fs");
  for (const f of readdirSync(mdir).filter((f) => f.endsWith(".sql")).sort()) {
    for (const stmt of readFileSync(join(mdir, f), "utf8").split("--> statement-breakpoint")) {
      if (stmt.trim()) await proxy.env.DB.prepare(stmt).run();
    }
  }
  const ctx = { waitUntil() {}, passThroughOnException() {} };
  const server = serve({
    fetch: (req: Request) => app.fetch(req, proxy.env, ctx as never),
    port: 0,
    hostname: "127.0.0.1",
  });
  closers.push(() => server.close());
  await new Promise((r) => server.once("listening", r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function startGithub(handler: ReturnType<typeof fakeGithub>["fetch"]) {
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const r = await handler(`http://x${req.url}`, {
      method: req.method,
      headers: req.headers as never,
      body: body || undefined,
    });
    res.writeHead(r.status, { "content-type": "application/json" }).end(await r.text());
  });
  closers.push(() => server.close());
  return `http://127.0.0.1:${await listen(server)}`;
}

interface Run {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** Run the paranoiac client without blocking the event loop (the daemon lives in this process). */
function runCli(
  args: string[],
  env: Record<string, string>,
  input?: string,
): { done: Promise<Run>; stderr: () => string } {
  // The developer's own PARANOIAC_RELAY/PROVIDER (register reads them) must not leak into the test relay.
  const { PARANOIAC_RELAY: _r, PARANOIAC_PROVIDER: _p, ...inherited } = process.env;
  const child = spawn("python3", ["-I", CLI, ...args], {
    env: { ...inherited, PARANOIAC_POLL_INTERVAL: "1", PARANOIAC_NO_CACHE: "1", ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => (stdout += d));
  child.stderr.on("data", (d) => (stderr += d));
  child.stdin.end(input ?? "");
  return {
    stderr: () => stderr,
    done: new Promise((resolve) => child.on("close", (code) => resolve({ code, stdout, stderr }))),
  };
}

async function waitFor<T>(what: string, fn: () => T | undefined | false, ms = 30_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

const ALLOW = (label: string) => `
policy:
  default: deny
  rules:
    - label: ${label}
      provider: github-app
      repos: ["acme/*"]
      maxPermissions: { contents: write }
`;

interface Ctx {
  relayUrl: string;
  daemon: Daemon;
  source: ConfigSource;
  cfgPath: string;
  cfgBase: string;
  home: string;
  env: Record<string, string>;
  ghCalls: ReturnType<typeof fakeGithub>["calls"];
  gh: ReturnType<typeof fakeGithub>;
  stop: () => void;
}
let t: Ctx;
const itemsOf = (kind: Item["kind"]) => [...t.daemon.items.values()].filter((i) => i.kind === kind);

beforeAll(async () => {
  const relayUrl = await startRelay();
  const rsa = genRsa();
  const gh = fakeGithub(rsa.publicKeyPem, "42", {
    "acme/widgets": 7,
    "acme/gadgets": 8,
    "other/thing": 9,
  });
  const ghUrl = await startGithub(gh.fetch);

  const dir = mkdtempSync(join(tmpdir(), "kp-it-"));
  writeFileSync(join(dir, "app.pem"), rsa.privateKeyPem, { mode: 0o600 });
  const cfgBase =
    `relay: ${relayUrl}\nproviders:\n  github-app:\n    appId: "42"\n    privateKey: ./app.pem\n    apiBase: ${ghUrl}\n`;
  const cfgPath = join(dir, "key-provider.yaml");
  writeFileSync(cfgPath, cfgBase);

  const source = new ConfigSource(cfgPath);
  const { config } = source.load();
  const store = new StateStore(source.statePath(config));
  const { state } = await ensureRegistered(store, relayUrl);
  const logs: string[] = [];
  const daemon = new Daemon({
    state: store,
    relay: new ProviderRelay(relayUrl, state.pullToken),
    config: source,
    log: (l) => logs.push(l),
    mode: "manual",
  });
  const abort = new AbortController();
  const loop = daemon.run(abort.signal, 2); // real long-poll against W
  closers.push(async () => {
    abort.abort();
    await loop;
  });

  const home = join(dir, "consumer-home");
  t = {
    relayUrl,
    daemon,
    source,
    cfgPath,
    cfgBase,
    home,
    env: { PARANOIAC_HOME: home },
    ghCalls: gh.calls,
    gh,
    stop: () => abort.abort(),
  };
  (t as unknown as { providerId: string }).providerId = state.providerId;
}, 120_000);

const providerId = () => (t as unknown as { providerId: string }).providerId;

test(
  "enroll: the fingerprint the paranoiac client prints is the one the provider shows; both derive the same PSK",
  async () => {
    const enroll = runCli([
      "register",
      "--relay",
      t.relayUrl,
      "--provider",
      providerId(),
      "--label",
      "devbox",
    ], t.env);

    const item = await waitFor("enrollment in the provider inbox", () => itemsOf("enroll")[0]);
    const printed = await waitFor(
      "fingerprint on the consumer",
      () => enroll.stderr().match(/fingerprint\s+([0-9a-f-]{19})/)?.[1],
    );
    if (item.kind !== "enroll") throw new Error("unreachable");
    expect(item.label).toBe("devbox");
    expect(printed).toBe(item.fingerprint); // the human compare, automated
    expect(printed).toBe(await fingerprint(item.consumerPublicKey)); // paranoiac's SHA-256/grouping == JS's

    await t.daemon.approve(item.n);
    const res = await enroll.done;
    expect(res.code, res.stderr).toBe(0);

    const identity = JSON.parse(readFileSync(join(t.home, "identity.json"), "utf8"));
    expect(statSync(join(t.home, "identity.json")).mode & 0o777).toBe(0o600);
    const mine = t.daemon.consumers.find((w) => w.consumerId === identity.consumerId);
    expect(mine).toBeTruthy();
    expect(identity.psk).toBe(mine!.psk); // X25519 + HKDF interop: paranoiac == WebCrypto
    expect(identity.relay).toBe(t.relayUrl);
  },
  60_000,
);

test("enroll again without --force refuses; with a wrong provider id the relay can't even find it", async () => {
  const again = await runCli(["register", "--relay", t.relayUrl, "--provider", providerId()], t.env)
    .done;
  expect(again.code).toBe(1);
  expect(again.stderr).toMatch(/already enrolled/);

  const wrong = await runCli([
    "register",
    "--relay",
    t.relayUrl,
    "--provider",
    "A".repeat(22),
    "--force",
  ], { PARANOIAC_HOME: join(t.home, "x") }).done;
  expect(wrong.code).toBe(1);
  expect(wrong.stderr).toMatch(/could not fetch provider/);
});

test("enroll aborts if the relay serves a key that doesn't hash to the provider id (MITM)", async () => {
  const mitm = await generateProviderIdentity();
  const evil = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" }).end(
      JSON.stringify({ providerId: providerId(), publicKey: mitm.publicKey }),
    );
  });
  closers.push(() => evil.close());
  const port = await listen(evil);
  const r = await runCli([
    "register",
    "--relay",
    `http://127.0.0.1:${port}`,
    "--provider",
    providerId(),
  ], { PARANOIAC_HOME: join(t.home, "mitm") }).done;
  expect(r.code).toBe(1);
  expect(r.stderr).toMatch(/does not match provider id/);
  expect(existsSync(join(t.home, "mitm", "identity.json"))).toBe(false);
});

test("a denied enrollment leaves no identity behind", async () => {
  const home = join(t.home, "denied");
  const enroll = runCli([
    "register",
    "--relay",
    t.relayUrl,
    "--provider",
    providerId(),
    "--label",
    "intruder",
  ], { PARANOIAC_HOME: home });
  const item = await waitFor(
    "intruder enrollment",
    () => itemsOf("enroll").find((i) => i.kind === "enroll" && i.label === "intruder"),
  );
  await t.daemon.deny(item.n);
  const res = await enroll.done;
  expect(res.code).toBe(1);
  expect(res.stderr).toMatch(/denied/);
  expect(existsSync(join(home, "identity.json"))).toBe(false);
}, 60_000);

test(
  "auto mode: policy-allowed request returns a token; the fake GitHub verified the RS256 JWT",
  async () => {
    writeFileSync(t.cfgPath, t.cfgBase + ALLOW("devbox"));
    t.daemon.setMode("auto");

    const res = await runCli([
      "token",
      "--owner",
      "acme",
      "--repo",
      "widgets",
      "--perm",
      "contents=read",
      "--reason",
      "ci build",
    ], t.env).done;
    expect(res.code, res.stderr).toBe(0);
    expect(res.stdout.trim()).toBe("ghs_fake_widgets_contents");
    expect(t.ghCalls.at(-1)).toMatchObject({
      method: "POST",
      body: { repositories: ["widgets"], permissions: { contents: "read" } },
    });
  },
  60_000,
);

test(
  "auto mode: no --perm asks for contents=write (within the ceiling); --perm overrides",
  async () => {
    const d = await runCli(["token", "--owner", "acme", "--repo", "gadgets"], t.env)
      .done;
    expect(d.stdout.trim()).toBe("ghs_fake_gadgets_contents");
    expect(t.ghCalls.at(-1)!.body.permissions).toEqual({ contents: "write" });
    const w = await runCli([
      "token",
      "--owner",
      "acme",
      "--repo",
      "gadgets",
      "--perm",
      "contents=write",
    ], t.env).done;
    expect(w.stdout.trim()).toBe("ghs_fake_gadgets_contents");
    expect(t.ghCalls.at(-1)!.body.permissions).toEqual({ contents: "write" });
  },
  60_000,
);

test("auto mode: a request outside the policy is denied and never reaches GitHub", async () => {
  const before = t.ghCalls.length;
  const over = await runCli(["token", "--owner", "other", "--repo", "thing"], t.env)
    .done;
  expect(over.code).toBe(1);
  expect(over.stderr).toMatch(/denied/);
  const admin = await runCli([
    "token",
    "--owner",
    "acme",
    "--repo",
    "widgets",
    "--perm",
    "contents=admin",
  ], t.env).done;
  expect(admin.code).toBe(1);
  expect(t.ghCalls.length).toBe(before);
}, 60_000);

test("a GitHub-side failure reaches the consumer as a provider error, not a timeout", async () => {
  const r = await runCli(
    ["token", "--owner", "acme", "--repo", "not-installed"],
    t.env,
  ).done;
  expect(r.code).toBe(1);
  expect(r.stderr).toMatch(/provider error: installation lookup failed \(404\)/);
}, 60_000);

test(
  "manual mode: the request waits in the inbox until approved; then a second one is denied",
  async () => {
    t.daemon.setMode("manual");
    const req = runCli([
      "token",
      "--owner",
      "acme",
      "--repo",
      "widgets",
      "--reason",
      "need it",
    ], t.env);
    const item = await waitFor("request in inbox", () => itemsOf("request")[0]);
    if (item.kind !== "request") throw new Error("unreachable");
    expect(item.request.body.reason).toBe("need it");
    expect(item.advice.action).toBe("allow"); // advisory only in manual mode
    await t.daemon.approve(item.n);
    expect((await req.done).stdout.trim()).toBe("ghs_fake_widgets_contents");

    const req2 = runCli(["token", "--owner", "acme", "--repo", "widgets"], t.env);
    const item2 = await waitFor("second request", () => itemsOf("request")[0]);
    await t.daemon.deny(item2.n);
    const res2 = await req2.done;
    expect(res2.code).toBe(1);
    expect(res2.stderr).toMatch(/denied/);
  },
  90_000,
);

test(
  "git-credential: speaks the credential protocol, with an expiry; ignores other hosts",
  async () => {
    t.daemon.setMode("auto");
    const input = "protocol=https\nhost=github.com\npath=acme/widgets.git\n\n";
    const res = await runCli(["git-credential", "get"], t.env, input).done;
    expect(res.code, res.stderr).toBe(0);
    const kv = Object.fromEntries(
      res.stdout.trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)),
    );
    expect(kv).toMatchObject({
      protocol: "https",
      host: "github.com",
      username: "x-access-token",
      password: "ghs_fake_widgets_contents",
    });
    expect(Number(kv.password_expiry_utc)).toBeGreaterThan(Date.now() / 1000);

    const w = await runCli(
      ["git-credential", "get"],
      t.env,
      "protocol=https\nhost=github.com\npath=acme/gadgets\n\n",
    ).done;
    expect(w.stdout).toContain("password=ghs_fake_gadgets_contents");
    expect(t.ghCalls.at(-1)!.body.permissions).toEqual({ contents: "write" });

    const other = await runCli(
      ["git-credential", "get"],
      t.env,
      "protocol=https\nhost=gitlab.com\npath=a/b\n\n",
    ).done;
    expect(other.code).toBe(0);
    expect(other.stdout).toBe("");
    const store = await runCli(
      ["git-credential", "store"],
      t.env,
      "protocol=https\nhost=github.com\n\n",
    ).done;
    expect(store.code).toBe(0);
    expect(store.stdout).toBe("");

    const nopath = await runCli(
      ["git-credential", "get"],
      t.env,
      "protocol=https\nhost=github.com\n\n",
    ).done;
    expect(nopath.code).toBe(1);
    expect(nopath.stderr).toMatch(/useHttpPath/);
  },
  90_000,
);

test(
  "a consumer holding the wrong PSK is dropped by the provider (request just times out)",
  async () => {
    const id = JSON.parse(readFileSync(join(t.home, "identity.json"), "utf8"));
    const wrong = Buffer.alloc(32, 7).toString("base64url");
    const r = await runCli(["token", "--owner", "acme", "--repo", "widgets"], {
      PARANOIAC_CONSUMER_ID: id.consumerId,
      PARANOIAC_PSK: wrong,
      PARANOIAC_WORKER_URL: t.relayUrl,
      PARANOIAC_POLL_TIMEOUT: "3",
    }).done;
    expect(r.code).toBe(1);
    expect(r.stderr).toMatch(/timed out/);
    expect(t.daemon.items.size).toBe(0);
  },
  60_000,
);

test("register --relay alone lists only the providers that chose to be public", async () => {
  const home = { PARANOIAC_HOME: join(t.home, "lister") };
  const none = await runCli(["register", "--relay", t.relayUrl], home).done;
  expect(none.code).toBe(1);
  expect(none.stderr).toMatch(/lists no providers/);

  t.daemon.setPublic(true); // the provider's own choice; the run loop publishes it
  for (let i = 0;; i++) {
    const r = await fetch(`${t.relayUrl}/providers`);
    const ps = ((await r.json()) as { providers: { providerId: string }[] }).providers;
    if (ps.some((p) => p.providerId === providerId())) break;
    if (i > 100) throw new Error("provider never appeared in /providers");
    await new Promise((r) => setTimeout(r, 100));
  }
  const listed = await runCli(["register", "--relay", t.relayUrl], home).done;
  expect(listed.code).toBe(1); // no tty here, so it can't ask which one
  expect(listed.stderr).toContain(providerId());
  expect(listed.stderr).toMatch(/github-app@127\.0\.0\.1/);
  expect(listed.stderr).toMatch(/pass --provider/);
  expect(existsSync(join(t.home, "lister", "identity.json"))).toBe(false);
  t.daemon.setPublic(false);
}, 60_000);

test("audit: the relay recorded issued / denied / error outcomes with scope but no token", async () => {
  const rows = await t.daemon.audit(50);
  const outcomes = new Set(rows.map((r) => r.outcome));
  expect(outcomes).toEqual(new Set(["issued", "denied", "error"]));
  expect(rows.every((r) => r.label === "devbox")).toBe(true);
  expect(JSON.stringify(rows)).not.toContain("ghs_");
});

test("revoke: the consumer can no longer even submit requests", async () => {
  await t.daemon.revokeConsumer("devbox");
  const r = await runCli(["token", "--owner", "acme", "--repo", "widgets"], t.env)
    .done;
  expect(r.code).toBe(1);
  expect(r.stderr).toMatch(/failed to submit request/);
}, 60_000);

test("not enrolled: a clear error pointing at `enroll`", async () => {
  const r = await runCli(["token", "--owner", "a", "--repo", "b"], {
    PARANOIAC_HOME: join(t.home, "empty"),
  }).done;
  expect(r.code).toBe(1);
  expect(r.stderr).toMatch(/not enrolled.*paranoiac register/);
});

/* --------------- second consumer ("ci"): GitHub failure modes, revocation, grants --------------- */

const ci = { home: "", env: {} as Record<string, string> };

async function enrollCi() {
  ci.home = join(t.home, "ci");
  ci.env = { PARANOIAC_HOME: ci.home };
  const enroll = runCli(
    ["register", "--relay", t.relayUrl, "--provider", providerId(), "--label", "ci"],
    ci.env,
  );
  const item = await waitFor(
    "ci enrollment",
    () => itemsOf("enroll").find((i) => i.kind === "enroll" && i.label === "ci"),
  );
  await t.daemon.approve(item.n);
  expect((await enroll.done).code).toBe(0);
}

const WIDGETS = ["token", "--owner", "acme", "--repo", "widgets"];

test(
  "ci enrolls; GitHub refusing the mint (App lacks the permission) reaches it as a provider error",
  async () => {
    await enrollCi();
    writeFileSync(t.cfgPath, t.cfgBase + ALLOW("ci"));
    t.daemon.setMode("auto");

    t.gh.fail.mint = 422;
    const r = await runCli(WIDGETS, ci.env).done;
    t.gh.fail.mint = undefined;
    expect(r.code).toBe(1);
    expect(r.stderr).toMatch(/provider error: token mint failed \(422\)/);

    t.gh.fail.install = 500;
    const r2 = await runCli(WIDGETS, ci.env).done;
    t.gh.fail.install = undefined;
    expect(r2.stderr).toMatch(/provider error: installation lookup failed \(500\)/);

    // and the provider is still fine afterwards
    const ok = await runCli(WIDGETS, ci.env).done;
    expect(ok.code, ok.stderr).toBe(0);
  },
  120_000,
);

test(
  "git-credential through real git: `git credential fill` gets the token; other hosts get nothing",
  async () => {
    const fill = (input: string) =>
      new Promise<{ code: number | null; out: string }>((resolve) => {
        const child = spawn("git", [
          "-c",
          "credential.helper=",
          "-c",
          `credential.helper=!python3 -I ${CLI} git-cred`,
          "-c",
          "credential.useHttpPath=true",
          "credential",
          "fill",
        ], {
          env: {
            ...process.env,
            ...ci.env,
            GIT_TERMINAL_PROMPT: "0",
            PARANOIAC_POLL_INTERVAL: "1",
          },
          stdio: ["pipe", "pipe", "pipe"],
        });
        let out = "";
        child.stdout.on("data", (d) => (out += d));
        child.stdin.end(input);
        child.on("close", (code) => resolve({ code, out }));
      });

    const gh = await fill("protocol=https\nhost=github.com\npath=acme/widgets.git\n\n");
    expect(gh.code).toBe(0);
    expect(gh.out).toMatch(/^username=x-access-token$/m);
    expect(gh.out).toMatch(/^password=ghs_fake_widgets_contents$/m);
    expect(t.ghCalls.at(-1)!.body.permissions).toEqual({ contents: "write" }); // always write

    const other = await fill("protocol=https\nhost=gitlab.com\npath=acme/widgets.git\n\n");
    expect(other.code).not.toBe(0); // nobody answered; git (prompts disabled) gives up
    expect(other.out).not.toContain("password=");
  },
  60_000,
);

test("approve <n> for a period: the next request returns without touching the inbox", async () => {
  t.daemon.setMode("manual");
  writeFileSync(t.cfgPath, t.cfgBase); // no policy: everything asks
  const first = runCli(WIDGETS, ci.env);
  const item = await waitFor("ci request in inbox", () => itemsOf("request")[0]);
  await t.daemon.approve(item.n, 30 * 60_000);
  expect((await first.done).stdout.trim()).toBe("ghs_fake_widgets_contents");

  const before = t.ghCalls.length;
  const second = await runCli(WIDGETS, ci.env).done; // no one is at the keyboard
  expect(second.code, second.stderr).toBe(0);
  expect(second.stdout.trim()).toBe("ghs_fake_widgets_contents");
  expect(itemsOf("request")).toEqual([]);
  expect(t.ghCalls.length).toBeGreaterThan(before);

  // a different repo still needs a human
  const other = runCli(["token", "--owner", "acme", "--repo", "gadgets"], ci.env);
  const item2 = await waitFor("gadgets request in inbox", () => itemsOf("request")[0]);
  await t.daemon.deny(item2.n);
  expect((await other.done).code).toBe(1);
}, 120_000);

test("token cache: a second token for the same repo is served locally; the gh loader uses it", async () => {
  const cached = { ...ci.env, PARANOIAC_NO_CACHE: "" }; // cache on (the harness turns it off)
  rmSync(join(ci.home, "tokens.json"), { force: true }); // the git-credential test above cached one
  const before = t.ghCalls.length;
  const one = await runCli(WIDGETS, cached).done; // grant is active: issued without a human
  expect(one.code, one.stderr).toBe(0);
  const mid = t.ghCalls.length;
  expect(mid).toBeGreaterThan(before);
  const two = await runCli(WIDGETS, cached).done;
  expect(two.stdout.trim()).toBe(one.stdout.trim());
  expect(t.ghCalls.length).toBe(mid); // no new mint
  expect(statSync(join(ci.home, "tokens.json")).mode & 0o777).toBe(0o600);

  // `gh` is the same program under another name: it execs the real gh with GH_TOKEN
  const bin = join(dirname(ci.home), "ghbin");
  const real = join(dirname(ci.home), "realgh");
  mkdirSync(bin, { recursive: true });
  mkdirSync(real, { recursive: true });
  symlinkSync(CLI, join(bin, "gh"));
  writeFileSync(join(real, "gh"), '#!/bin/sh\necho "gh $* token=$GH_TOKEN"\n', { mode: 0o755 });
  const g = await runCli(["gh", "api", "-R", "acme/widgets", "repos/acme/widgets"], {
    ...cached,
    PARANOIAC_REPO: "acme/widgets", // the loader knows nothing about gh's -R
    PATH: `${bin}:${real}:${process.env.PATH}`,
  }).done;
  expect(g.code, g.stderr).toBe(0);
  expect(g.stdout.trim()).toBe(`gh api -R acme/widgets repos/acme/widgets token=${one.stdout.trim()}`);
  expect(t.ghCalls.length).toBe(mid); // served from the cache
}, 120_000);

test("revoking a consumer deletes its live tokens at GitHub, and it can't ask again", async () => {
  const before = t.gh.revoked.length;
  const msg = await t.daemon.revokeConsumer("ci");
  expect(msg).toMatch(/revoked \d+\/\d+ live token\(s\) at the provider/);
  expect(t.gh.revoked.length).toBeGreaterThan(before);
  expect(t.gh.revoked.every((tok) => tok.startsWith("ghs_fake_"))).toBe(true);

  const r = await runCli(WIDGETS, ci.env).done;
  expect(r.code).toBe(1);
  expect(r.stderr).toMatch(/failed to submit request/);
  expect(t.daemon.listGrants()).toEqual([]); // its grant died with it
}, 60_000);
