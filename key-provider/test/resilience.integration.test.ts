/**
 * The daemon against a real HTTP relay (the real Worker app on a real local D1) that
 * goes away and comes back: it must log the disconnect, retry, log the reconnect, and
 * — when the relay comes back with an empty database — re-register the same identity.
 * No consumer, no GitHub: this is about the provider ↔ relay link.
 */
import { serve } from "@hono/node-server";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, expect, test } from "vitest";
import { getPlatformProxy } from "wrangler";
import app from "../../api/src/index";
import { generateX25519, ProviderRelay } from "../src";
import { ConfigSource, Daemon, ensureRegistered, reregister, StateStore } from "../src/node";

const here = dirname(fileURLToPath(import.meta.url));
const closers: Array<() => unknown> = [];
afterAll(async () => {
  for (const c of closers.reverse()) await c();
});

/** A fresh local D1 with the real migrations applied. */
async function newDb() {
  const proxy = await getPlatformProxy<Env>({
    configPath: join(here, "../../api/wrangler.toml"),
    persist: false,
  });
  closers.push(proxy.dispose);
  const dir = join(here, "../../api/drizzle");
  for (const f of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    for (const stmt of readFileSync(join(dir, f), "utf8").split("--> statement-breakpoint")) {
      if (stmt.trim()) await proxy.env.DB.prepare(stmt).run();
    }
  }
  return proxy.env;
}

const ctx = { waitUntil() {}, passThroughOnException() {} };
function serveRelay(env: Env, port: number) {
  const server = serve({
    fetch: (req: Request) => app.fetch(req, env, ctx as never),
    port,
    hostname: "127.0.0.1",
  });
  return new Promise<{ stop: () => Promise<void> }>((resolve) =>
    server.once("listening", () =>
      resolve({
        stop: () =>
          new Promise<void>((r) => {
            // closeAllConnections: a stopped relay must also drop in-flight long-polls
            (server as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
            server.close(() => r());
          }),
      }))
  );
}

async function freePort() {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const port = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

async function waitFor<T>(what: string, fn: () => T | undefined | false, ms = 30_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

async function start(port: number, env: Env) {
  const relayUrl = `http://127.0.0.1:${port}`;
  const dir = mkdtempSync(join(tmpdir(), "kp-res-"));
  const cfg = join(dir, "key-provider.yaml");
  writeFileSync(cfg, `relay: ${relayUrl}\nproviders: {}\n`);
  const source = new ConfigSource(cfg);
  const { config } = source.load();
  const store = new StateStore(source.statePath(config));
  const { state } = await ensureRegistered(store, relayUrl);
  const relay = new ProviderRelay(relayUrl, state.pullToken);
  const logs: string[] = [];
  const daemon = new Daemon({
    state: store,
    relay,
    config: source,
    log: (l) => logs.push(l),
    reregister: async () => void (await reregister(store, relay)),
  });
  const abort = new AbortController();
  const loop = daemon.run(abort.signal, 1);
  closers.push(async () => {
    abort.abort();
    await loop;
  });
  return { relayUrl, daemon, logs, store, providerId: state.providerId, env };
}

/** A consumer asks the provider to enroll it; resolves once the provider's inbox shows it. */
async function enrollArrives(p: Awaited<ReturnType<typeof start>>, label: string) {
  const kp = await generateX25519();
  const res = await fetch(`${p.relayUrl}/enroll`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      providerId: p.providerId,
      enrollId: crypto.randomUUID(),
      label,
      publicKey: kp.publicKey,
    }),
  });
  expect(res.status).toBe(202);
  await waitFor(
    `enrollment "${label}" in the inbox`,
    () => [...p.daemon.items.values()].some((i) => i.kind === "enroll" && i.label === label),
  );
}

test(
  "relay restarts with the same database: disconnect logged once, then reconnected, nothing lost",
  async () => {
    const env = await newDb();
    const port = await freePort();
    let relay = await serveRelay(env, port);
    const p = await start(port, env);
    await enrollArrives(p, "before");

    await relay.stop();
    await waitFor("disconnect log", () => p.logs.some((l) => l.startsWith("relay disconnected")));
    await waitFor("a retry", () => p.logs.some((l) => l.startsWith("relay still unreachable")));
    expect(p.logs.filter((l) => l.startsWith("relay disconnected"))).toHaveLength(1);

    relay = await serveRelay(env, port);
    closers.push(relay.stop);
    await waitFor("reconnect log", () => p.logs.includes("relay reconnected"), 40_000);
    expect(p.logs.some((l) => l.includes("re-registering"))).toBe(false); // the relay still knew us

    await enrollArrives(p, "after"); // and the link really works again
  },
  90_000,
);

test(
  "relay comes back with an EMPTY database: the provider re-registers the same identity and carries on",
  async () => {
    const env1 = await newDb();
    const port = await freePort();
    let relay = await serveRelay(env1, port);
    const p = await start(port, env1);
    const idBefore = p.providerId;
    const tokenBefore = p.store.load()!.pullToken;

    await relay.stop();
    await waitFor("disconnect log", () => p.logs.some((l) => l.startsWith("relay disconnected")));

    const env2 = await newDb(); // a wiped relay
    relay = await serveRelay(env2, port);
    closers.push(relay.stop);
    await waitFor("re-registration", () => p.logs.includes("re-registered with the relay"), 40_000);
    await waitFor("reconnect log", () => p.logs.includes("relay reconnected"));

    const after = p.store.load()!;
    expect(after.providerId).toBe(idBefore); // same identity: consumers' pinned id still valid
    expect(after.pullToken).not.toBe(tokenBefore); // but a fresh credential
    const known = await fetch(`${p.relayUrl}/provider/${idBefore}`);
    expect(known.status).toBe(200);

    await enrollArrives(p, "after-reset");
  },
  90_000,
);

test(
  "two daemons on one state file after a relay reset: the loser adopts the winner's token instead of 409-ing forever",
  async () => {
    const port = await freePort();
    const relayUrl = `http://127.0.0.1:${port}`;
    const server1 = await serveRelay(await newDb(), port);
    const store = new StateStore(join(mkdtempSync(join(tmpdir(), "kp-res-")), "state.json"));
    const { state } = await ensureRegistered(store, relayUrl);
    const a = new ProviderRelay(relayUrl, state.pullToken);
    const b = new ProviderRelay(relayUrl, state.pullToken);
    await server1.stop();

    const server2 = await serveRelay(await newDb(), port); // wiped relay: both hold the old token
    closers.push(server2.stop);
    await Promise.all([reregister(store, a), reregister(store, b)]);

    const disk = store.load()!;
    expect(disk.pullToken).not.toBe(state.pullToken);
    expect(a.currentPullToken).toBe(disk.pullToken);
    expect(b.currentPullToken).toBe(disk.pullToken);
  },
  60_000,
);

test("a relay that is down when the daemon starts never exits it: first registration retries (see cli.ts)", async () => {
  // The retry lives in cli.ts's main(); here we assert its building block fails the way main() expects.
  const port = await freePort();
  const cfgDir = mkdtempSync(join(tmpdir(), "kp-res-"));
  const store = new StateStore(join(cfgDir, "s.json"));
  await expect(ensureRegistered(store, `http://127.0.0.1:${port}`)).rejects.toBeInstanceOf(
    TypeError,
  );
});
