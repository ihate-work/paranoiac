import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, test } from "vitest";
import { getPlatformProxy } from "wrangler";
import app from "./index";

// The real Hono app against a real local D1 (miniflare, via wrangler's
// getPlatformProxy), with the real generated migration applied. This is the DB
// coverage the pre-DB unit tests in index.test.ts deliberately skip.

const here = dirname(fileURLToPath(import.meta.url));
let env: Env;
let limited: Env; // same DB, rate limiting on
let dispose: () => Promise<void>;

beforeAll(async () => {
  const proxy = await getPlatformProxy<Env>({
    configPath: join(here, "../wrangler.toml"),
    persist: false,
  });
  // Rate limiting is off for the suite (many registrations from one "ip"); the limits tests turn it on.
  env = { ...proxy.env, RATE_LIMIT_OFF: "1" } as Env;
  limited = proxy.env;
  dispose = proxy.dispose;
  const dir = join(here, "../drizzle");
  for (const f of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    for (const stmt of readFileSync(join(dir, f), "utf8").split("--> statement-breakpoint")) {
      if (stmt.trim()) await env.DB.prepare(stmt).run();
    }
  }
}, 60_000);
afterAll(async () => dispose?.());

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const call = (path: string, init: RequestInit = {}) => app.request(path, init, env, ctx);
const json = (body: unknown, token?: string): RequestInit => ({
  method: "POST",
  headers: {
    "content-type": "application/json",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  },
  body: JSON.stringify(body),
});
const auth = (token: string): RequestInit => ({ headers: { authorization: `Bearer ${token}` } });

const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const randomPub = () => b64url(crypto.getRandomValues(new Uint8Array(32)));
const uuid = () => crypto.randomUUID();
const consumerIdOf = () => "c_" + b64url(crypto.getRandomValues(new Uint8Array(12)));
const mac = "a".repeat(64);

async function registerProvider() {
  const res = await call("/provider/register", json({ publicKey: randomPub() }));
  expect(res.status).toBe(200);
  return (await res.json()) as { providerId: string; pullToken: string };
}

/** Enroll + approve a consumer under `p`; returns its consumerId. */
async function enrollConsumer(p: { providerId: string; pullToken: string }, label = "devbox") {
  const enrollId = uuid();
  const consumerId = consumerIdOf();
  expect(
    (await call(
      "/enroll",
      json({ providerId: p.providerId, enrollId, label, publicKey: randomPub() }),
    )).status,
  ).toBe(202);
  expect(
    (await call(
      "/enroll/decision",
      json({ status: "approved", enrollId, consumerId, confirm: mac }, p.pullToken),
    )).status,
  ).toBe(200);
  return { consumerId, enrollId };
}

const signedFor = (consumerId: string, requestId = uuid()) => {
  const body = {
    consumerId,
    requestId,
    issuedAt: Math.floor(Date.now() / 1000),
    scope: { provider: "github-app", owner: "acme", repo: "widgets" },
  };
  return {
    requestId,
    signed: { payload: Buffer.from(JSON.stringify(body)).toString("base64url"), mac },
  };
};

test("provider registration: id derives from the key, duplicates are refused, key is fetchable", async () => {
  const publicKey = randomPub();
  const res = await call("/provider/register", json({ publicKey }));
  const { providerId, pullToken } = (await res.json()) as { providerId: string; pullToken: string };
  expect(providerId).toHaveLength(22);
  expect(pullToken.length).toBeGreaterThan(20);

  // Re-registering the same (public) key must not rotate the pull-token.
  expect((await call("/provider/register", json({ publicKey }))).status).toBe(409);

  const got = await call(`/provider/${providerId}`);
  expect(await got.json()).toEqual({ providerId, publicKey });
  expect((await call(`/provider/${"Z".repeat(22)}`)).status).toBe(404);
});

test("enrollment: pending → approve → consumer sees consumerId+confirm; registration is created", async () => {
  const p = await registerProvider();
  const enrollId = uuid();
  const publicKey = randomPub();
  await call(
    "/enroll",
    json({ providerId: p.providerId, enrollId, label: "devbox-agent", publicKey }),
  );

  // consumer polling before a decision
  const before = await call(`/enroll/response?providerId=${p.providerId}&enrollId=${enrollId}`);
  expect(before.status).toBe(202);

  // provider sees it, with the consumer key + label
  const pend = (await (await call("/pending", auth(p.pullToken))).json()) as any;
  expect(pend.enrollments).toHaveLength(1);
  expect(pend.enrollments[0]).toMatchObject({ enrollId, label: "devbox-agent", publicKey });

  const consumerId = consumerIdOf();
  expect(
    (await call(
      "/enroll/decision",
      json({ status: "approved", enrollId, consumerId, confirm: mac }, p.pullToken),
    )).status,
  ).toBe(200);
  // deciding twice is refused
  expect((await call("/enroll/decision", json({ status: "denied", enrollId }, p.pullToken))).status)
    .toBe(409);

  const after = await call(`/enroll/response?providerId=${p.providerId}&enrollId=${enrollId}`);
  expect(await after.json()).toEqual({ status: "approved", consumerId, confirm: mac });
  // no longer pending for the provider
  expect(((await (await call("/pending", auth(p.pullToken))).json()) as any).enrollments)
    .toHaveLength(0);
});

test("enrollment: denial is relayed; an unknown provider is a 404", async () => {
  const p = await registerProvider();
  const enrollId = uuid();
  await call(
    "/enroll",
    json({ providerId: p.providerId, enrollId, label: "x", publicKey: randomPub() }),
  );
  await call("/enroll/decision", json({ status: "denied", enrollId }, p.pullToken));
  const res = await call(`/enroll/response?providerId=${p.providerId}&enrollId=${enrollId}`);
  expect(await res.json()).toEqual({ status: "denied" });

  const nope = await call(
    "/enroll",
    json({ providerId: "Q".repeat(22), enrollId: uuid(), label: "x", publicKey: randomPub() }),
  );
  expect(nope.status).toBe(404);
});

test("enrollment: a provider's queue is bounded", async () => {
  const p = await registerProvider();
  for (let i = 0; i < 20; i++) {
    expect(
      (await call(
        "/enroll",
        json({
          providerId: p.providerId,
          enrollId: uuid(),
          label: `c${i}`,
          publicKey: randomPub(),
        }),
      )).status,
    ).toBe(202);
  }
  const over = await call(
    "/enroll",
    json({
      providerId: p.providerId,
      enrollId: uuid(),
      label: "one-too-many",
      publicKey: randomPub(),
    }),
  );
  expect(over.status).toBe(429);
});

test("a consumerId can't be claimed twice", async () => {
  const p = await registerProvider();
  const a = await enrollConsumer(p);
  const enrollId = uuid();
  await call(
    "/enroll",
    json({ providerId: p.providerId, enrollId, label: "dup", publicKey: randomPub() }),
  );
  const res = await call(
    "/enroll/decision",
    json({ status: "approved", enrollId, consumerId: a.consumerId, confirm: mac }, p.pullToken),
  );
  expect(res.status).toBe(409);
});

test("request → aggregate pending → outcome → response → audit, scoped to the owning provider", async () => {
  const p = await registerProvider();
  const other = await registerProvider();
  const { consumerId } = await enrollConsumer(p, "ci");
  const { requestId, signed } = signedFor(consumerId);

  expect((await call("/request", json(signed))).status).toBe(200);

  const pend = (await (await call("/pending", auth(p.pullToken))).json()) as any;
  expect(pend.requests).toHaveLength(1);
  expect(pend.requests[0].signed).toEqual(signed);
  // another provider sees none of it
  expect(((await (await call("/pending", auth(other.pullToken))).json()) as any).requests)
    .toHaveLength(0);

  const outcome = {
    status: "issued",
    consumerId,
    requestId,
    response: { iv: "aXY=", ciphertext: "Y3Q=", tag: "b".repeat(64) },
  };
  // another provider cannot post an outcome for this consumer
  expect((await call("/outcome", json(outcome, other.pullToken))).status).toBe(401);
  expect((await call("/outcome", json(outcome, "garbage"))).status).toBe(401);
  expect((await call("/outcome", json(outcome, p.pullToken))).status).toBe(200);

  const resp = await call(`/response?consumerId=${consumerId}&requestId=${requestId}`);
  expect(((await resp.json()) as any).status).toBe("issued");
  expect(((await (await call("/pending", auth(p.pullToken))).json()) as any).requests).toHaveLength(
    0,
  );

  const audit = (await (await call("/audit", auth(p.pullToken))).json()) as any[];
  expect(audit).toHaveLength(1);
  expect(audit[0]).toMatchObject({
    consumerId,
    label: "ci",
    outcome: "issued",
    scope: { owner: "acme", repo: "widgets" },
  });
  expect(await (await call("/audit", auth(other.pullToken))).json()).toEqual([]);
  expect((await call(`/audit?consumerId=${consumerId}`, auth(other.pullToken))).status).toBe(404);
});

test("a request for an unenrolled consumer is refused", async () => {
  const res = await call("/request", json(signedFor("c_neverenrolled01").signed));
  expect(res.status).toBe(404);
});

test("revoke: only the owner may revoke; afterwards requests are refused", async () => {
  const p = await registerProvider();
  const other = await registerProvider();
  const { consumerId } = await enrollConsumer(p);

  expect((await call("/consumer/revoke", json({ consumerId }, other.pullToken))).status).toBe(404);
  expect((await call("/consumer/revoke", json({ consumerId }))).status).toBe(401);
  expect((await call("/consumer/revoke", json({ consumerId }, p.pullToken))).status).toBe(200);
  expect((await call("/request", json(signedFor(consumerId).signed))).status).toBe(404);
});

test("pending long-poll returns as soon as an enrollment arrives", async () => {
  const p = await registerProvider();
  const started = Date.now();
  const polling = call("/pending?wait=10", auth(p.pullToken));
  setTimeout(() => {
    void call(
      "/enroll",
      json({ providerId: p.providerId, enrollId: uuid(), label: "late", publicKey: randomPub() }),
    );
  }, 1200);
  const body = (await (await polling).json()) as any;
  expect(body.enrollments).toHaveLength(1);
  expect(Date.now() - started).toBeLessThan(8000);
}, 20_000);

test("pending with no wait returns immediately and empty", async () => {
  const p = await registerProvider();
  const started = Date.now();
  const body = (await (await call("/pending", auth(p.pullToken))).json()) as any;
  expect(body).toEqual({ requests: [], enrollments: [] });
  expect(Date.now() - started).toBeLessThan(2000);
});

/* ------------------------------- abuse limits ------------------------------ */

test("open endpoints reject oversized bodies", async () => {
  const big = "x".repeat(20 * 1024);
  for (const path of ["/provider/register", "/enroll", "/request"]) {
    const res = await app.request(path, json({ publicKey: big }), limited, ctx);
    expect(res.status, path).toBe(413);
  }
});

test("a consumer can't queue more than the per-consumer pending cap", async () => {
  const p = await registerProvider();
  const { consumerId } = await enrollConsumer(p);
  for (let i = 0; i < 10; i++) {
    expect((await call("/request", json(signedFor(consumerId).signed))).status).toBe(200);
  }
  expect((await call("/request", json(signedFor(consumerId).signed))).status).toBe(429);
  // another consumer is unaffected
  const other = await enrollConsumer(p, "other");
  expect((await call("/request", json(signedFor(other.consumerId).signed))).status).toBe(200);
});

test("registration is rate limited per client; the limit resets with the window", async () => {
  const reg = () =>
    app.request("/provider/register", json({ publicKey: randomPub() }), limited, ctx);
  const statuses: number[] = [];
  for (let i = 0; i < 12; i++) statuses.push((await reg()).status);
  expect(statuses.filter((s) => s === 200).length).toBe(10);
  expect(statuses.slice(10)).toEqual([429, 429]);
  const limitedRes = await reg();
  expect(limitedRes.headers.get("retry-after")).toMatch(/^\d+$/);

  // age the window: the next request starts a fresh one
  await limited.DB.prepare("UPDATE rate_limits SET window_start = window_start - 120").run();
  expect((await reg()).status).toBe(200);
});

test("listing: unlisted by default; only the provider's own PUT lists it; it can withdraw", async () => {
  const p = await registerProvider();
  const listed = async () => ((await (await call("/providers")).json()) as { providers: { providerId: string; name?: string; kinds: unknown[] }[] }).providers;
  expect((await listed()).some((x) => x.providerId === p.providerId)).toBe(false);

  const meta = { listed: true, name: "ihate", kinds: [{ kind: "github-app", hosts: ["github.com"] }] };
  const put = (body: unknown, token?: string) =>
    call("/provider/meta", { ...json(body, token), method: "PUT" });
  expect((await put(meta)).status).toBe(401); // no token
  expect((await put(meta, "not-a-token")).status).toBe(401);
  expect((await put({ listed: "yes" }, p.pullToken)).status).toBe(400);
  expect((await put({ listed: true, name: "x".repeat(65) }, p.pullToken)).status).toBe(400);
  expect((await listed()).some((x) => x.providerId === p.providerId)).toBe(false);

  expect((await put(meta, p.pullToken)).status).toBe(200);
  expect((await listed()).find((x) => x.providerId === p.providerId)).toEqual({
    providerId: p.providerId,
    name: "ihate",
    kinds: meta.kinds,
  });
  // listing never exposes secrets, and an unlisted provider stays reachable by id
  expect(JSON.stringify(await listed())).not.toContain(p.pullToken);

  expect((await put({ listed: false }, p.pullToken)).status).toBe(200);
  expect((await listed()).some((x) => x.providerId === p.providerId)).toBe(false);
  expect((await call(`/provider/${p.providerId}`)).status).toBe(200);
});
