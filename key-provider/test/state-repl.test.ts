import { mkdtempSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { expect, test } from "vitest";
import type { ProviderRelayPort } from "../src";
import { ConfigSource, Daemon, ensureRegistered, Repl, StateStore } from "../src/node";
import { main } from "../src/node/cli";

const tmp = () => mkdtempSync(join(tmpdir(), "kp-"));

test("first run registers with the relay and writes a 0600 state file; second run resumes", async () => {
  const store = new StateStore(join(tmp(), "nested", "state.json"));
  const calls: string[] = [];
  const fetch = async (url: string, init?: RequestInit) => {
    calls.push(url);
    const { publicKey } = JSON.parse(String(init!.body));
    // act like W: id = b64url(sha256(pub)[0:16])
    const { providerIdOf } = await import("../src");
    return new Response(
      JSON.stringify({ providerId: await providerIdOf(publicKey), pullToken: "tok" }),
    );
  };
  const a = await ensureRegistered(store, "http://relay.test", fetch);
  expect(a.created).toBe(true);
  expect(statSync(store.path).mode & 0o777).toBe(0o600);
  const b = await ensureRegistered(store, "http://relay.test", fetch);
  expect(b.created).toBe(false);
  expect(b.state.providerId).toBe(a.state.providerId);
  expect(calls).toEqual(["http://relay.test/provider/register"]);
  await expect(ensureRegistered(store, "http://other.test", fetch)).rejects.toThrow(
    /registered with/,
  );
});

test("registration fails loudly if the relay derives a different provider id", async () => {
  const store = new StateStore(join(tmp(), "state.json"));
  const fetch = async () =>
    new Response(JSON.stringify({ providerId: "x".repeat(22), pullToken: "t" }));
  await expect(ensureRegistered(store, "http://relay.test", fetch)).rejects.toThrow(
    /different provider id/,
  );
  expect(store.load()).toBeNull();
});

test("config: bad file at startup is an error; relative paths resolve against the config dir", () => {
  const dir = tmp();
  const p = join(dir, "c.yaml");
  writeFileSync(p, "relay: nope");
  expect(() => new ConfigSource(p).load()).toThrow(/relay/);
  writeFileSync(p, "relay: http://r.test\nstate: ./s.json\n");
  const src = new ConfigSource(p);
  expect(src.statePath(src.load().config)).toBe(join(dir, "s.json"));
  expect(src.resolvePath("~/x")).toMatch(/\/x$/);
});

function replHarness(tty = false) {
  const dir = tmp();
  const cfg = join(dir, "c.yaml");
  writeFileSync(cfg, "relay: http://r.test\nproviders: {}\npolicy: { default: deny, rules: [] }\n");
  const store = new StateStore(join(dir, "s.json"));
  store.save({
    version: 1,
    relay: "http://r.test",
    providerId: "P".repeat(22),
    pullToken: "t",
    publicKey: "A".repeat(43),
    privateKey: "x",
    consumers: [{ consumerId: "c_abcdefgh1234", psk: "p", label: "devbox" }],
    issued: [],
  });
  const relay: ProviderRelayPort = {
    pending: async () => ({ requests: [], enrollments: [] }),
    decideEnrollment: async () => ({ ok: true }),
    postOutcome: async () => ({ ok: true }),
    revokeConsumer: async () => ({ ok: true }),
    audit: async () => [{
      id: 1,
      createdAt: "2026-01-01 00:00:00",
      consumerId: "c_abcdefgh1234",
      label: "devbox",
      scope: { provider: "github-app", owner: "acme", repo: "widgets" },
      outcome: "issued",
    }],
  };
  const source = new ConfigSource(cfg);
  const lines: string[] = [];
  const daemon = new Daemon({ state: store, relay, config: source, log: (l) => lines.push(l) });
  const input = new PassThrough();
  const output = new PassThrough();
  (output as unknown as { isTTY: boolean }).isTTY = tty;
  let text = "";
  output.on("data", (d) => (text += d));
  const repl = new Repl(daemon, { input, output }, () => source.load().config);
  return { daemon, repl, input, text: () => text };
}

test("REPL: commands run in order, output is printed, quit ends it", async () => {
  const { repl, input, text } = replHarness();
  const done = repl.start();
  input.write("help\ninfo\nconsumer\nmode auto\nmode\naudit\nls\nbogus\nquit\n");
  await done;
  const t = text();
  expect(t).toContain("approve <n>");
  expect(t).toContain("paranoiac register --relay http://r.test --provider " + "P".repeat(22));
  expect(t).toContain("c_abcdefgh1234  \"devbox\"");
  expect(t).toContain("AUTO MODE");
  expect(t).toContain("mode: auto");
  expect(t).toContain("issued \"devbox\"");
  expect(t).toContain("(nothing pending)");
  expect(t).toContain("unknown command \"bogus\"");
  expect(repl.quit).toBe(true);
});

test("REPL: bad input is reported, not fatal; EOF without quit is distinguishable", async () => {
  const { repl, input, text } = replHarness();
  const done = repl.start();
  input.write("approve\napprove 9\nmode sideways\nconsumer revoke\nshow 1\n");
  input.end();
  await done;
  const t = text();
  expect(t).toContain("expected an item number");
  expect(t).toContain("no pending item #9");
  expect(t).toContain("mode must be auto or manual");
  expect(t).toContain("usage: consumer revoke");
  expect(repl.quit).toBe(false);
});

test("REPL at a terminal: Ctrl-D and Ctrl-C quit; `exit` too", async () => {
  for (const keys of ["\x04", "\x03", "exit\n"]) {
    const { repl, input } = replHarness(true);
    const done = repl.start();
    input.write(keys);
    await done;
    expect(repl.quit, JSON.stringify(keys)).toBe(true);
  }
});

test("Daemon.run: aborting cancels an in-flight long-poll and the in-flight provider call at once", async () => {
  const { daemon } = replHarness();
  const seen: (AbortSignal | undefined)[] = [];
  (daemon as unknown as { d: { relay: ProviderRelayPort } }).d.relay.pending = (_w, signal) => {
    seen.push(signal);
    return new Promise((_res, rej) =>
      signal?.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError")), { once: true })
    );
  };
  const stop = new AbortController();
  const t0 = Date.now();
  const run = daemon.run(stop.signal, 25); // a 25s long-poll
  await new Promise((r) => setTimeout(r, 50));
  stop.abort();
  await run;
  expect(Date.now() - t0).toBeLessThan(2000);
  expect(seen[0]).toBeDefined();
});

test("CLI: --help, missing --config and bad flags exit cleanly without touching anything", async () => {
  const sink = () => {
    const s = new PassThrough();
    let t = "";
    s.on("data", (d) => (t += d));
    return { s, t: () => t };
  };
  const o = sink(), e = sink();
  const io = { stdin: process.stdin, stdout: o.s as any, stderr: e.s as any };
  expect(await main(["--help"], io)).toBe(0);
  expect(o.t()).toContain("usage: key-provider");
  expect(await main([], io)).toBe(2);
  expect(e.t()).toContain("--config is required");
  expect(await main(["--config", "x", "--mode", "yolo"], io)).toBe(2);
  expect(await main(["frobnicate", "--config", "x"], io)).toBe(2);
});

test("REPL: approve accepts `for <duration>` or a trailing duration; bad forms are reported", async () => {
  const { repl, input, text } = replHarness();
  const done = repl.start();
  input.write(
    "grants\napprove 9 for 30m\na 9 2h\napprove 9 for\napprove 9 for 99h\napprove 9 for 1d\ngrants revoke 5\nquit\n",
  );
  await done;
  const t = text();
  expect(t).toContain("(no live grants)");
  // the number was parsed out, so the failure is about the missing item, not the syntax
  expect((t.match(/no pending item #9/g) ?? []).length).toBe(2);
  expect(t).toContain("usage: approve <n> for <30m|2h>");
  expect(t).toContain("capped at 24h");
  expect(t).toContain("bad duration \"1d\"");
  expect(t).toContain("no live grant #5");
});
