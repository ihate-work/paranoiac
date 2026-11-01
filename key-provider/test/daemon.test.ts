import type {
  AuditEntry,
  EnrollmentDecision,
  PendingEnrollment,
  PendingRequest,
  ProviderMeta,
  RequestOutcome,
} from "@paranoiac/shared";
import { decodeRequestPayload } from "@paranoiac/shared";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, expect, test } from "vitest";
import {
  consumerFinish,
  deriveConsumerKeys,
  generateProviderIdentity,
  generateX25519,
  openResponse,
  type ProviderRelayPort,
  RelayError,
} from "../src";
import { ConfigSource, Daemon, type Mode, parseDuration, StateStore } from "../src/node";
import { fakeGithub, genRsa, signedRequest } from "./helpers";

class FakeRelay implements ProviderRelayPort {
  requests: PendingRequest[] = [];
  enrollments: PendingEnrollment[] = [];
  outcomes: RequestOutcome[] = [];
  decisions: EnrollmentDecision[] = [];
  revoked: string[] = [];
  failDecision = false;
  metas: ProviderMeta[] = [];

  async pending() {
    return { requests: [...this.requests], enrollments: [...this.enrollments] };
  }
  async postOutcome(o: RequestOutcome) {
    this.outcomes.push(o);
    this.requests = this.requests.filter((r) =>
      decodeRequestPayload(r.signed.payload).requestId !== o.requestId
    );
    return { ok: true };
  }
  async decideEnrollment(d: EnrollmentDecision) {
    if (this.failDecision) throw new Error("relay /enroll/decision failed (500)");
    this.decisions.push(d);
    this.enrollments = this.enrollments.filter((e) => e.enrollId !== d.enrollId);
    return { ok: true };
  }
  async putMeta(m: ProviderMeta) {
    this.metas.push(m);
    return { ok: true };
  }
  async revokeConsumer(consumerId: string) {
    this.revoked.push(consumerId);
    return { ok: true };
  }
  async audit(): Promise<AuditEntry[]> {
    return [];
  }
}

const CONFIG = (extra = "") => `
relay: http://relay.test
providers:
  github-app:
    appId: "42"
    privateKey: ./app.pem
policy:
  default: deny
  rules:
${extra}
`;
const ALLOW_DEVBOX = `    - label: devbox
      provider: github-app
      repos: ["acme/*"]
      maxPermissions: { contents: write }
`;

let dir: string;
let rsa: ReturnType<typeof genRsa>;
let gh: ReturnType<typeof fakeGithub>;
let relay: FakeRelay;
let logs: string[];
let notified: number[];

const cfgPath = () => join(dir, "key-provider.yaml");
const setConfig = (extra?: string) => writeFileSync(cfgPath(), CONFIG(extra));

async function makeDaemon(mode: Mode = "manual", reregister?: () => Promise<void>) {
  const store = new StateStore(join(dir, "state.json"));
  const id = await generateProviderIdentity();
  store.save({
    version: 1,
    relay: "http://relay.test",
    providerId: id.providerId,
    pullToken: "pt",
    publicKey: id.publicKey,
    privateKey: id.privateKey,
    consumers: [],
    issued: [],
  });
  const source = new ConfigSource(cfgPath());
  source.load(); // the CLI validates the config at startup, which also seeds "last good"
  const daemon = new Daemon({
    state: store,
    relay,
    config: source,
    fetch: gh.fetch,
    mode,
    log: (l) => logs.push(l),
    notify: (i) => notified.push(i.n),
    reregister,
  });
  return { daemon, store, id };
}

/** Enroll a consumer through the daemon; returns what a consumer would end up with. */
async function enroll(
  daemon: Daemon,
  id: Awaited<ReturnType<typeof generateProviderIdentity>>,
  label = "devbox",
) {
  const consumer = await generateX25519();
  const enrollId = crypto.randomUUID();
  relay.enrollments.push({
    enrollId,
    label,
    publicKey: consumer.publicKey,
    receivedAt: Math.floor(Date.now() / 1000),
  });
  await daemon.poll();
  const item = [...daemon.items.values()].find((i) => i.kind === "enroll")!;
  await daemon.approve(item.n);
  const d = relay.decisions.at(-1)!;
  if (d.status !== "approved") throw new Error("not approved");
  const psk = await consumerFinish({
    providerId: id.providerId,
    providerPublicKey: id.publicKey,
    consumer,
    enrollId,
    consumerId: d.consumerId,
    confirm: d.confirm,
  });
  return { consumerId: d.consumerId, psk, label };
}

const queue = async (
  consumer: { consumerId: string; psk: string; label: string },
  scope?: Record<string, unknown>,
  over?: Record<string, unknown>,
) => {
  const { signed } = await signedRequest(consumer, scope, over);
  relay.requests.push({
    signed,
    receivedAt: Math.floor(Date.now() / 1000),
    observedIp: "10.0.0.9",
  });
};

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "kp-"));
  rsa = genRsa();
  writeFileSync(join(dir, "app.pem"), rsa.privateKeyPem, { mode: 0o600 });
  gh = fakeGithub(rsa.publicKeyPem, "42", {
    "acme/widgets": 7,
    "acme/gadgets": 8,
    "other/thing": 9,
  });
  relay = new FakeRelay();
  logs = [];
  notified = [];
  setConfig();
});

test("enrollment is manual: it waits in the inbox with a fingerprint, then yields a PSK both sides share", async () => {
  const { daemon, store, id } = await makeDaemon("auto"); // even in auto mode
  const consumer = await generateX25519();
  const enrollId = crypto.randomUUID();
  relay.enrollments.push({
    enrollId,
    label: "devbox",
    publicKey: consumer.publicKey,
    receivedAt: 1,
  });

  await daemon.poll();
  const item = daemon.items.get(1)!;
  expect(item).toMatchObject({ kind: "enroll", label: "devbox" });
  expect(item.kind === "enroll" && item.fingerprint).toMatch(/^[0-9a-f]{4}(-[0-9a-f]{4}){3}$/);
  expect(notified).toEqual([1]);
  expect(relay.decisions).toEqual([]);

  expect(await daemon.approve(1)).toMatch(/enrolled "devbox" as c_/);
  const d = relay.decisions[0]!;
  if (d.status !== "approved") throw new Error("expected approval");
  const psk = await consumerFinish({
    providerId: id.providerId,
    providerPublicKey: id.publicKey,
    consumer,
    enrollId,
    consumerId: d.consumerId,
    confirm: d.confirm,
  });
  expect(store.load()!.consumers).toEqual([
    expect.objectContaining({ consumerId: d.consumerId, psk, label: "devbox" }),
  ]);
  expect(daemon.items.size).toBe(0);
});

test("approving an enrollment appends a commented stub policy rule that matches nothing", async () => {
  const { daemon, id } = await makeDaemon();
  setConfig("    # my existing rules\n" + ALLOW_DEVBOX);
  await enroll(daemon, id, "build-box");
  const text = readFileSync(cfgPath(), "utf8");
  expect(text).toContain("my existing rules"); // comments survive
  expect(text).toContain("label: build-box");
  expect(text).toContain("stub for newly enrolled");
  await enroll(daemon, id, "build-box"); // second enrollment, same label: no duplicate stub
  expect(text.match(/label: build-box/g)).toHaveLength(1);
  expect(readFileSync(cfgPath(), "utf8").match(/label: build-box/g)).toHaveLength(1);
});

test("denying an enrollment relays the denial and stores nothing", async () => {
  const { daemon, store } = await makeDaemon();
  relay.enrollments.push({
    enrollId: crypto.randomUUID(),
    label: "intruder",
    publicKey: (await generateX25519()).publicKey,
    receivedAt: 1,
  });
  await daemon.poll();
  await daemon.deny(1);
  expect(relay.decisions[0]).toMatchObject({ status: "denied" });
  expect(store.load()!.consumers).toEqual([]);
});

test("a relay failure while approving an enrollment rolls the state back", async () => {
  const { daemon, store } = await makeDaemon();
  relay.enrollments.push({
    enrollId: crypto.randomUUID(),
    label: "devbox",
    publicKey: (await generateX25519()).publicKey,
    receivedAt: 1,
  });
  await daemon.poll();
  relay.failDecision = true;
  await expect(daemon.approve(1)).rejects.toThrow(/500/);
  expect(store.load()!.consumers).toEqual([]);
  expect(daemon.items.has(1)).toBe(true); // can retry
});

test("manual mode: every verified request waits for a human, with the policy shown as advice", async () => {
  const { daemon, id } = await makeDaemon("manual");
  setConfig(ALLOW_DEVBOX);
  const consumer = await enroll(daemon, id);
  await queue(consumer);
  await daemon.poll();

  expect(relay.outcomes).toEqual([]);
  const item = [...daemon.items.values()][0]!;
  expect(item).toMatchObject({ kind: "request", advice: { action: "allow" } });
  if (item.kind !== "request") throw new Error("not a request");
  expect(item.steps.map((t) => t.replace(/ \(.*?\)/, ""))).toEqual([
    expect.stringContaining("policy: rule #0"),
    expect.stringContaining("mode manual: policy is advice only"),
    "no live grant covers it",
  ]);

  expect(await daemon.approve(item.n)).toMatch(/token issued/);
  const out = relay.outcomes[0]!;
  if (out.status !== "issued") throw new Error(JSON.stringify(out));
  const plain = await openResponse<any>(
    await deriveConsumerKeys(consumer.psk),
    out.response,
    out.requestId,
    consumer.consumerId,
  );
  expect(plain.token).toBe("ghs_fake_widgets_contents");
});

test("manual deny posts a denied outcome", async () => {
  const { daemon, id } = await makeDaemon();
  const consumer = await enroll(daemon, id);
  await queue(consumer);
  await daemon.poll();
  await daemon.deny([...daemon.items.keys()][0]!);
  expect(relay.outcomes[0]).toMatchObject({ status: "denied", consumerId: consumer.consumerId });
});

test("auto mode: policy allow mints with no human; policy deny is audited as denied; ask waits", async () => {
  const { daemon, id } = await makeDaemon("auto");
  setConfig(ALLOW_DEVBOX);
  const consumer = await enroll(daemon, id);

  await queue(consumer, { provider: "github-app", owner: "acme", repo: "widgets" }); // allowed
  await queue(consumer, { provider: "github-app", owner: "other", repo: "thing" }); // no rule → default deny
  await queue(consumer, {
    provider: "github-app",
    owner: "acme",
    repo: "gadgets",
    permissions: { contents: "admin" },
  }); // exceeds ceiling
  await daemon.poll();

  expect(relay.outcomes.map((o) => o.status).sort()).toEqual(["denied", "denied", "issued"]);
  expect(daemon.items.size).toBe(0);
  expect(logs.filter((l) => l.startsWith("auto:"))).toHaveLength(3);
  expect(gh.calls.filter((c) => c.method === "POST")).toHaveLength(1); // only the allowed one reached GitHub

  setConfig(ALLOW_DEVBOX.replace("default: deny", "")); // sanity: file still parses
  setConfig(CONFIG("").replace("default: deny", "default: ask"));
  await queue(consumer, { provider: "github-app", owner: "other", repo: "thing" });
  await daemon.poll();
  expect(daemon.items.size).toBe(1); // semi-auto: unmatched → ask
});

test("policy is re-read on every decision: edits apply without a restart", async () => {
  const { daemon, id } = await makeDaemon("auto");
  const consumer = await enroll(daemon, id); // stub rule only: allows nothing
  await queue(consumer);
  await daemon.poll();
  expect(relay.outcomes.at(-1)!.status).toBe("denied");

  setConfig(ALLOW_DEVBOX);
  await queue(consumer);
  await daemon.poll();
  expect(relay.outcomes.at(-1)!.status).toBe("issued");

  setConfig(""); // revoke the allow
  await queue(consumer);
  await daemon.poll();
  expect(relay.outcomes.at(-1)!.status).toBe("denied");
});

test("a broken config edit fails closed (ask) instead of keeping the old allow, and recovers", async () => {
  const { daemon, id } = await makeDaemon("auto");
  setConfig(ALLOW_DEVBOX);
  const consumer = await enroll(daemon, id);

  writeFileSync(cfgPath(), "relay: [this is: not valid");
  await queue(consumer);
  await daemon.poll();
  expect(relay.outcomes.filter((o) => o.status === "issued")).toHaveLength(0);
  expect(daemon.items.size).toBe(1);
  expect(logs.some((l) => /config error/.test(l))).toBe(true);

  setConfig(ALLOW_DEVBOX);
  await queue(consumer);
  await daemon.poll();
  expect(relay.outcomes.at(-1)!.status).toBe("issued");
  expect(logs.some((l) => /config OK again/.test(l))).toBe(true);
});

test("the PEM path is re-read at each mint: swapping the key file needs no restart", async () => {
  const { daemon, id } = await makeDaemon("auto");
  setConfig(ALLOW_DEVBOX);
  const consumer = await enroll(daemon, id);
  await queue(consumer);
  await daemon.poll();
  expect(relay.outcomes.at(-1)!.status).toBe("issued");

  writeFileSync(join(dir, "app.pem"), genRsa().privateKeyPem, { mode: 0o600 }); // GitHub doesn't know this one
  await queue(consumer);
  await daemon.poll();
  expect(relay.outcomes.at(-1)).toMatchObject({
    status: "error",
    detail: expect.stringMatching(/401/),
  });
});

test("a group-readable key file produces a warning (once)", async () => {
  const { daemon, id } = await makeDaemon("auto");
  setConfig(ALLOW_DEVBOX);
  const consumer = await enroll(daemon, id);
  chmodSync(join(dir, "app.pem"), 0o644);
  await queue(consumer);
  await queue(consumer);
  await daemon.poll();
  expect(logs.filter((l) => /accessible by group\/others/.test(l))).toHaveLength(1);
});

test("unverifiable requests never reach a human or the policy: bad MAC, unknown consumer, stale", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const consumer = await enroll(daemon, id);
  const { signed } = await signedRequest(consumer);
  relay.requests.push({ signed: { ...signed, mac: "0".repeat(64) }, receivedAt: 1 });
  relay.requests.push({
    signed: (await signedRequest({ ...consumer, consumerId: "c_unknown00001", psk: consumer.psk }))
      .signed,
    receivedAt: 1,
  });
  relay.requests.push({
    signed: (await signedRequest(consumer, undefined, { issuedAt: 5 })).signed,
    receivedAt: 1,
  });
  await daemon.poll();
  await daemon.poll(); // still listed by the relay: not re-logged
  expect(daemon.items.size).toBe(0);
  expect(relay.outcomes).toEqual([]);
  expect(logs.filter((l) => l.startsWith("dropped request"))).toHaveLength(3);
});

test("inbox items disappear when the relay stops listing them (expired / settled elsewhere)", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const consumer = await enroll(daemon, id);
  await queue(consumer);
  await daemon.poll();
  expect(daemon.items.size).toBe(1);
  relay.requests = [];
  await daemon.poll();
  expect(daemon.items.size).toBe(0);
  expect(logs.some((l) => /no longer pending/.test(l))).toBe(true);
});

test("a GitHub failure on manual approve is reported to the consumer as an error outcome", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const consumer = await enroll(daemon, id);
  await queue(consumer, { provider: "github-app", owner: "acme", repo: "not-installed" });
  await daemon.poll();
  expect(await daemon.approve(2)).toMatch(/mint failed: installation lookup failed \(404\)/);
  expect(relay.outcomes[0]).toMatchObject({ status: "error" });
});

test("revoke removes the consumer locally and at the relay; its queued requests vanish", async () => {
  const { daemon, store, id } = await makeDaemon("manual");
  const consumer = await enroll(daemon, id, "devbox");
  await enroll(daemon, id, "other");
  await queue(consumer);
  await daemon.poll();
  expect(daemon.items.size).toBe(1);

  expect(await daemon.revokeConsumer("devbox")).toMatch(/revoked "devbox"/);
  expect(relay.revoked).toEqual([consumer.consumerId]);
  expect(store.load()!.consumers.map((w) => w.label)).toEqual(["other"]);
  expect(daemon.items.size).toBe(0);
  await expect(daemon.revokeConsumer("nope")).rejects.toThrow(/no consumer/);
});

test("revoke kills the consumer's live tokens at GitHub, and only theirs", async () => {
  const { daemon, store, id } = await makeDaemon("manual");
  const a = await enroll(daemon, id, "devbox");
  const b = await enroll(daemon, id, "other");
  await queue(a, { provider: "github-app", owner: "acme", repo: "widgets" });
  await queue(b, { provider: "github-app", owner: "acme", repo: "gadgets" });
  await daemon.poll();
  for (const n of [...daemon.items.keys()].filter((k) => daemon.items.get(k)!.kind === "request")) {
    await daemon.approve(n);
  }
  expect(store.load()!.issued.map((i) => i.token).sort()).toEqual([
    "ghs_fake_gadgets_contents",
    "ghs_fake_widgets_contents",
  ]);

  const msg = await daemon.revokeConsumer("devbox");
  expect(msg).toMatch(/revoked 1\/1 live token\(s\) at the provider/);
  expect(gh.revoked).toEqual(["ghs_fake_widgets_contents"]);
  expect(store.load()!.issued.map((i) => i.token)).toEqual(["ghs_fake_gadgets_contents"]);
});

test("revoke still removes the consumer when GitHub refuses, and says the token lives on", async () => {
  const { daemon, store, id } = await makeDaemon("manual");
  const a = await enroll(daemon, id, "devbox");
  await queue(a);
  await daemon.poll();
  await daemon.approve(2);
  gh.fail.revoke = 500;
  const msg = await daemon.revokeConsumer("devbox");
  expect(msg).toMatch(
    /revoked 0\/1 live token\(s\).*token revoke failed \(500\).*left live until they expire/,
  );
  expect(store.load()!.consumers).toEqual([]);
  expect(store.load()!.issued).toEqual([]);
});

test("expired tokens are pruned from the ledger and never sent to GitHub", async () => {
  const { daemon, store, id } = await makeDaemon("manual");
  const a = await enroll(daemon, id, "devbox");
  const s = store.load()!;
  store.save({
    ...s,
    issued: [{
      consumerId: a.consumerId,
      provider: "github-app",
      token: "ghs_old",
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    }],
  });
  const fresh = new Daemon({
    state: store,
    relay,
    config: new ConfigSource(cfgPath()),
    fetch: gh.fetch,
    log: () => {},
  });
  expect(await fresh.revokeConsumer("devbox")).toMatch(/no live tokens to revoke/);
  expect(gh.revoked).toEqual([]);
});

test("revoking an ambiguous label demands a consumerId", async () => {
  const { daemon, id } = await makeDaemon();
  const a = await enroll(daemon, id, "same");
  await enroll(daemon, id, "same");
  await expect(daemon.revokeConsumer("same")).rejects.toThrow(/ambiguous/);
  await expect(daemon.revokeConsumer(a.consumerId)).resolves.toMatch(/revoked/);
});

test("mode can be switched at runtime", async () => {
  const { daemon, id } = await makeDaemon("manual");
  setConfig(ALLOW_DEVBOX);
  const consumer = await enroll(daemon, id);
  await queue(consumer);
  await daemon.poll();
  expect(daemon.items.size).toBe(1);
  daemon.setMode("auto");
  await queue(consumer, { provider: "github-app", owner: "acme", repo: "gadgets" });
  await daemon.poll();
  expect(relay.outcomes.map((o) => o.status)).toEqual(["issued"]);
});

test("the daemon can't be constructed without registered state", () => {
  const store = new StateStore(join(dir, "missing.json"));
  expect(() => new Daemon({ state: store, relay, config: new ConfigSource(cfgPath()), log() {} }))
    .toThrow(/not initialised/);
});

const until = async (cond: () => boolean, ms = 5000) => {
  for (const t0 = Date.now(); !cond(); await new Promise((r) => setTimeout(r, 10))) {
    if (Date.now() - t0 > ms) throw new Error("timed out waiting");
  }
};

test("run(): a relay outage is logged once, retried, and 'reconnected' is logged; the loop never exits", async () => {
  setConfig();
  const { daemon } = await makeDaemon();
  let calls = 0;
  const real = relay.pending.bind(relay);
  relay.pending = async () => {
    if (++calls <= 2) throw new TypeError("fetch failed");
    return real();
  };
  const ac = new AbortController();
  const loop = daemon.run(ac.signal, 0);
  await until(() => logs.some((l) => l === "relay reconnected"));
  ac.abort();
  await loop;
  expect(logs.filter((l) => l.startsWith("relay disconnected")).length).toBe(1);
  expect(logs.some((l) => l.startsWith("relay still unreachable"))).toBe(true);
});

test("run(): a 401 re-registers instead of retrying forever", async () => {
  setConfig();
  let reregistered = 0;
  const { daemon } = await makeDaemon("manual", async () => void reregistered++);
  let calls = 0;
  const real = relay.pending.bind(relay);
  relay.pending = async () => {
    if (++calls === 1) throw new RelayError("/pending", 401);
    return real();
  };
  const ac = new AbortController();
  const loop = daemon.run(ac.signal, 0);
  await until(() => logs.includes("re-registered with the relay"));
  ac.abort();
  await loop;
  expect(reregistered).toBe(1);
});

/* -------------------------------- grants -------------------------------- */

const widgets = { provider: "github-app", owner: "acme", repo: "widgets" } as const;
const outcomesFor = (c: { consumerId: string }) =>
  relay.outcomes.filter((o) => o.consumerId === c.consumerId);

test("parseDuration: s/m/h, bare numbers are minutes, junk and >24h are refused", () => {
  expect(parseDuration("90s")).toBe(90_000);
  expect(parseDuration("30m")).toBe(1_800_000);
  expect(parseDuration("2h")).toBe(7_200_000);
  expect(parseDuration("5")).toBe(300_000);
  expect(parseDuration("24h")).toBe(86_400_000);
  for (const bad of ["", "h", "1d", "-5m", "0m", "1.5h", "25h"]) {
    expect(() => parseDuration(bad), bad).toThrow();
  }
});

test("approve <n> for a period: matching requests are then approved without a human, and logged", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const c = await enroll(daemon, id);
  await queue(c, widgets);
  await daemon.poll();
  const msg = await daemon.approve(2, parseDuration("30m"));
  expect(msg).toMatch(/token issued.*grant #1: matching requests auto-approved for 30m/);

  await queue(c, widgets); // same consumer, repo, permissions
  await daemon.poll();
  expect([...daemon.items.values()].filter((i) => i.kind === "request")).toEqual([]);
  expect(outcomesFor(c).map((o) => o.status)).toEqual(["issued", "issued"]);
  expect(logs.some((l) => /^grant #1: issued "devbox" github-app acme\/widgets/.test(l))).toBe(
    true,
  );
  expect(daemon.listGrants()).toHaveLength(1);
});

test("a grant is narrow: other repos, more permissions, and other consumers still wait for a human", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const c = await enroll(daemon, id, "devbox");
  const other = await enroll(daemon, id, "other");
  await queue(c, widgets);
  await daemon.poll();
  await daemon.approve(3, parseDuration("30m")); // granted: acme/widgets, contents=read (the default)

  await queue(c, { ...widgets, repo: "gadgets" }); // other repo
  await queue(c, { ...widgets, permissions: { contents: "write" } }); // more than was approved
  await queue(other, widgets); // other consumer
  await daemon.poll();
  const waiting = [...daemon.items.values()].filter((i) => i.kind === "request");
  expect(waiting).toHaveLength(3);

  await queue(c, { ...widgets, repo: "WIDGETS" }); // case-insensitive repo, same permissions
  await daemon.poll();
  expect(outcomesFor(c)).toHaveLength(2); // initial approval + the case-insensitive match
});

test("a write grant covers read requests for the same repo, not the other way around", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const c = await enroll(daemon, id);
  await queue(c, { ...widgets, permissions: { contents: "write" } });
  await daemon.poll();
  await daemon.approve(2, parseDuration("10m"));
  await queue(c, widgets); // read
  await daemon.poll();
  expect(outcomesFor(c)).toHaveLength(2);
});

test("grants expire, can be revoked, and die with their consumer", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const c = await enroll(daemon, id);
  await queue(c, widgets);
  await daemon.poll();
  await daemon.approve(2, 60); // 60 ms
  await new Promise((r) => setTimeout(r, 120));
  expect(daemon.listGrants()).toEqual([]);
  await queue(c, widgets);
  await daemon.poll();
  expect([...daemon.items.values()].filter((i) => i.kind === "request")).toHaveLength(1); // waits again

  const n = [...daemon.items.keys()].at(-1)!;
  await daemon.approve(n, parseDuration("30m"));
  expect(daemon.revokeGrant(daemon.listGrants()[0]!.id)).toMatch(/revoked/);
  expect(() => daemon.revokeGrant(99)).toThrow(/no live grant/);

  await queue(c, widgets);
  await daemon.poll();
  const k = [...daemon.items.keys()].at(-1)!;
  await daemon.approve(k, parseDuration("30m"));
  expect(daemon.listGrants()).toHaveLength(1);
  await daemon.revokeConsumer("devbox");
  expect(daemon.listGrants()).toEqual([]);
});

test("an explicit policy deny rule beats a grant; a broken config ignores grants (fail closed)", async () => {
  const { daemon, id } = await makeDaemon("manual");
  const c = await enroll(daemon, id);
  await queue(c, widgets);
  await daemon.poll();
  await daemon.approve(2, parseDuration("30m"));

  setConfig(`    - label: devbox
      provider: github-app
      repos: ["acme/widgets"]
      action: deny
`);
  await queue(c, widgets);
  await daemon.poll();
  expect([...daemon.items.values()].filter((i) => i.kind === "request")).toHaveLength(1);

  writeFileSync(cfgPath(), "relay: [oops");
  await queue(c, widgets);
  await daemon.poll();
  expect([...daemon.items.values()].filter((i) => i.kind === "request")).toHaveLength(2);
  expect(outcomesFor(c)).toHaveLength(1); // only the original approval
});

test("enrollments can't be approved for a period", async () => {
  const { daemon, id: _id } = await makeDaemon("manual");
  const consumer = await generateX25519();
  relay.enrollments.push({
    enrollId: crypto.randomUUID(),
    label: "x",
    publicKey: consumer.publicKey,
    receivedAt: Math.floor(Date.now() / 1000),
  });
  await daemon.poll();
  await expect(daemon.approve(1, 60_000)).rejects.toThrow(/enrollments are always one-off/);
  expect(daemon.items.size).toBe(1); // still there, not consumed
});

test("listing: the provider decides; default is not listed, changes are re-sent once", async () => {
  setConfig(ALLOW_DEVBOX);
  const { daemon } = await makeDaemon("manual");
  await daemon.publishMeta();
  expect(relay.metas).toEqual([{ listed: false, kinds: [{ kind: "github-app", hosts: ["github.com"] }] }]);
  await daemon.publishMeta();
  expect(relay.metas).toHaveLength(1); // unchanged: nothing sent

  writeFileSync(cfgPath(), `name: ihate\npublic: true\n` + CONFIG(ALLOW_DEVBOX));
  await daemon.publishMeta();
  expect(relay.metas.at(-1)).toMatchObject({ listed: true, name: "ihate" });
  expect(daemon.listed).toBe(true);

  daemon.setPublic(false); // REPL override beats the config
  await daemon.publishMeta();
  expect(relay.metas.at(-1)).toMatchObject({ listed: false, name: "ihate" });
  expect(daemon.listed).toBe(false);
  expect(logs.some((l) => /listed on the relay as "ihate"/.test(l))).toBe(true);
});

test("listing: a relay that rejects the metadata doesn't stop the daemon (warned once); a 401 re-registers", async () => {
  setConfig(ALLOW_DEVBOX);
  let reregistered = 0;
  const { daemon } = await makeDaemon("manual", async () => void reregistered++);
  relay.putMeta = async () => {
    throw new RelayError("/provider/meta", 404);
  };
  await daemon.publishMeta();
  await daemon.publishMeta();
  expect(logs.filter((l) => /could not publish listing/.test(l))).toHaveLength(1);

  relay.putMeta = async () => {
    throw new RelayError("/provider/meta", 401);
  };
  await expect(daemon.publishMeta()).rejects.toMatchObject({ status: 401 });
});
