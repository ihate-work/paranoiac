import {
  consumerDeregistrationSchema,
  decodeRequestPayload,
  enrollmentDecisionSchema,
  enrollmentRequestSchema,
  providerIdSchema,
  providerMetaSchema,
  providerRegistrationSchema,
  requestOutcomeSchema,
  signedTokenRequestSchema,
} from "@paranoiac/shared";
import { and, desc, eq, inArray, lt } from "drizzle-orm";
import { drizzle } from "drizzle-orm/d1";
import { Hono } from "hono";
import { providerIdOf, randomToken, sha256hex } from "./crypto";
import {
  auditLog,
  consumerRegistrations,
  enrollments,
  pendingRequests,
  providers,
  responses,
} from "./db/schema";
import { guard, MAX_PENDING_PER_CONSUMER } from "./limits";
import { sendTickle } from "./push";

/**
 * paranoiac Worker (W): a *blind* relay between key-consumers (WI) and
 * key-providers (the webui device or the headless daemon). W never holds the
 * PEM, app-JWT, PSK, or plaintext token. See doc/milestone-v0.2-key-provider.md.
 *
 *   provider → POST /provider/register  (stores its X25519 key; issues a pull-token)
 *   consumer → GET  /provider/:id       (fetch + pin the provider's key)
 *   consumer → POST /enroll             (ask a provider to accept it)
 *   consumer → GET  /enroll/response    (poll the decision; enrollId is the capability)
 *   provider → GET  /pending?wait=N     (aggregate long-poll: requests + enrollments)
 *   provider → POST /enroll/decision    (approve registers the consumerId under the provider)
 *   consumer → POST /request            (HMAC-signed; W can't forge or read secrets)
 *   provider → POST /outcome            (ciphertext is opaque to W)
 *   consumer → GET  /response           (capability via unguessable requestId)
 *   provider → POST /consumer/revoke, GET /audit
 */

/** Requests/responses older than this (seconds) are pruned and rejected. */
const FRESHNESS_WINDOW_S = 300;
/** Tolerated forward clock skew for issuedAt. */
const SKEW_S = 60;
/** Enrollment requests (and their decisions) live this long. */
const ENROLL_TTL_S = 600;
/** Max enrollments a provider may have queued (spam bound; see v0.2 doc §5). */
const MAX_PENDING_ENROLLMENTS = 20;
/** Upper bound for the `/pending?wait=` long-poll, and its D1 polling step. */
const MAX_WAIT_S = 25;
const WAIT_STEP_MS = 1000;

type Ctx = { Bindings: Env };

const app = new Hono<Ctx>();

// Opt-in request log (`make api` turns it on). Method, path+query, status, ms. Never
// headers or bodies, so pull-tokens and ciphertext stay out of the log.
app.use(async (c, next) => {
  const t0 = Date.now();
  await next();
  const on = c.env?.LOG_REQUESTS;
  if (on && on !== "0") {
    const url = new URL(c.req.url);
    console.log(
      `${c.req.method} ${url.pathname}${url.search} ${c.res.status} ${Date.now() - t0}ms`,
    );
  }
});

const nowS = () => Math.floor(Date.now() / 1000);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Authenticate a key-provider by its Bearer pull-token. */
async function authProvider(c: { env: Env; req: { header(n: string): string | undefined } }) {
  const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
  if (!bearer) return null;
  const db = drizzle(c.env.DB);
  const hash = await sha256hex(bearer);
  return (await db.select().from(providers).where(eq(providers.pullTokenHash, hash)).limit(1))[0]
    ?? null;
}

/** The consumer registration for `consumerId`, only if it belongs to `providerId`. */
async function ownedWi(db: ReturnType<typeof drizzle>, consumerId: string, providerId: string) {
  const reg = (await db.select().from(consumerRegistrations).where(
    eq(consumerRegistrations.consumerId, consumerId),
  ).limit(1))[0];
  return reg && reg.providerId === providerId ? reg : null;
}

/* ------------------------- provider registration ------------------------- */

app.post("/provider/register", guard("/provider/register"), async (c) => {
  const parsed = providerRegistrationSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid registration", issues: parsed.error.issues }, 400);
  }
  const { publicKey, pushSubscription } = parsed.data;

  const providerId = await providerIdOf(publicKey);
  const db = drizzle(c.env.DB);
  const existing =
    (await db.select().from(providers).where(eq(providers.providerId, providerId)).limit(1))[0];
  // First come, first served: the public key is not secret once registered, so a
  // re-register must never be able to take over (rotate) an existing pull-token.
  if (existing) return c.json({ error: "Provider already registered" }, 409);

  const pullToken = randomToken();
  try {
    await db.insert(providers).values({
      providerId,
      publicKey,
      pushSubscription: pushSubscription ? JSON.stringify(pushSubscription) : null,
      pullTokenHash: await sha256hex(pullToken),
    });
  } catch {
    // A concurrent register won the primary key between the check above and here.
    return c.json({ error: "Provider already registered" }, 409);
  }
  // Returned once; the provider stores it. W keeps only the hash.
  return c.json({ providerId, pullToken });
});

/** The provider sets (or withdraws) its listing; authenticated by its pull-token. */
app.put("/provider/meta", async (c) => {
  const provider = await authProvider(c);
  if (!provider) return c.json({ error: "Unauthorized" }, 401);
  const parsed = providerMetaSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Invalid metadata", issues: parsed.error.issues }, 400);
  const { listed, name, kinds } = parsed.data;
  await drizzle(c.env.DB).update(providers).set({
    listed,
    name: name ?? null,
    kinds: JSON.stringify(kinds),
  }).where(eq(providers.providerId, provider.providerId));
  return c.json({ ok: true });
});

/** Only providers that opted in. Unlisted ones stay reachable by id, as before. */
app.get("/providers", guard("/providers"), async (c) => {
  const rows = await drizzle(c.env.DB).select().from(providers).where(eq(providers.listed, true))
    .orderBy(providers.createdAt).limit(100);
  return c.json({
    providers: rows.map((r) => ({
      providerId: r.providerId,
      ...(r.name ? { name: r.name } : {}),
      kinds: r.kinds ? JSON.parse(r.kinds) : [],
    })),
  });
});

app.get("/provider/:id", async (c) => {
  const id = providerIdSchema.safeParse(c.req.param("id"));
  if (!id.success) return c.json({ error: "Invalid provider id" }, 400);
  const db = drizzle(c.env.DB);
  const row =
    (await db.select().from(providers).where(eq(providers.providerId, id.data)).limit(1))[0];
  if (!row) return c.json({ error: "Unknown provider" }, 404);
  return c.json({ providerId: row.providerId, publicKey: row.publicKey });
});

/* ------------------------------ enrollment ------------------------------ */

app.post("/enroll", guard("/enroll"), async (c) => {
  const parsed = enrollmentRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid enrollment", issues: parsed.error.issues }, 400);
  }
  const e = parsed.data;

  const db = drizzle(c.env.DB);
  const provider =
    (await db.select().from(providers).where(eq(providers.providerId, e.providerId)).limit(1))[0];
  if (!provider) return c.json({ error: "Unknown provider" }, 404);

  const t = nowS();
  await db.delete(enrollments).where(lt(enrollments.receivedAt, t - ENROLL_TTL_S));
  const queued = await db
    .select({ id: enrollments.enrollId })
    .from(enrollments)
    .where(and(eq(enrollments.providerId, e.providerId), eq(enrollments.status, "pending")));
  if (queued.length >= MAX_PENDING_ENROLLMENTS) {
    return c.json({ error: "Too many pending enrollments" }, 429);
  }

  await db
    .insert(enrollments)
    .values({
      enrollId: e.enrollId,
      providerId: e.providerId,
      label: e.label,
      publicKey: e.publicKey,
      observedIp: c.req.header("cf-connecting-ip") ?? undefined,
      receivedAt: t,
    })
    .onConflictDoNothing();

  if (provider.pushSubscription) {
    c.executionCtx.waitUntil(sendTickle(JSON.parse(provider.pushSubscription), c.env));
  }
  return c.json({ enrollId: e.enrollId, accepted: true }, 202);
});

app.get("/enroll/response", async (c) => {
  const providerId = c.req.query("providerId");
  const enrollId = c.req.query("enrollId");
  if (!providerId || !enrollId) return c.json({ error: "providerId and enrollId required" }, 400);

  const db = drizzle(c.env.DB);
  const row = (
    await db
      .select()
      .from(enrollments)
      .where(and(eq(enrollments.enrollId, enrollId), eq(enrollments.providerId, providerId)))
      .limit(1)
  )[0];
  if (!row || row.status === "pending" || row.receivedAt < nowS() - ENROLL_TTL_S) {
    return c.json({ status: "pending" }, 202);
  }
  if (row.status === "denied") return c.json({ status: "denied" });
  return c.json({ status: "approved", consumerId: row.consumerId, confirm: row.confirm });
});

app.post("/enroll/decision", async (c) => {
  const provider = await authProvider(c);
  if (!provider) return c.json({ error: "Unauthorized" }, 401);
  const parsed = enrollmentDecisionSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid decision", issues: parsed.error.issues }, 400);
  }
  const d = parsed.data;

  const db = drizzle(c.env.DB);
  const row = (
    await db
      .select()
      .from(enrollments)
      .where(
        and(eq(enrollments.enrollId, d.enrollId), eq(enrollments.providerId, provider.providerId)),
      )
      .limit(1)
  )[0];
  if (!row) return c.json({ error: "Unknown enrollment" }, 404);
  if (row.status !== "pending") return c.json({ error: "Already decided" }, 409);

  if (d.status === "denied") {
    await db.update(enrollments).set({ status: "denied" }).where(
      eq(enrollments.enrollId, d.enrollId),
    );
    return c.json({ ok: true });
  }

  const taken = (await db.select().from(consumerRegistrations).where(
    eq(consumerRegistrations.consumerId, d.consumerId),
  ).limit(1))[0];
  if (taken) return c.json({ error: "consumerId already in use" }, 409);
  await db.insert(consumerRegistrations).values({
    consumerId: d.consumerId,
    providerId: provider.providerId,
    label: row.label,
  });
  await db
    .update(enrollments)
    .set({ status: "approved", consumerId: d.consumerId, confirm: d.confirm })
    .where(eq(enrollments.enrollId, d.enrollId));
  return c.json({ ok: true });
});

app.post("/consumer/revoke", async (c) => {
  const provider = await authProvider(c);
  if (!provider) return c.json({ error: "Unauthorized" }, 401);
  const parsed = consumerDeregistrationSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Invalid request" }, 400);
  const { consumerId } = parsed.data;

  const db = drizzle(c.env.DB);
  if (!(await ownedWi(db, consumerId, provider.providerId))) {
    return c.json({ error: "Unknown workload identity" }, 404);
  }
  await db
    .update(consumerRegistrations)
    .set({ revokedAt: new Date().toISOString() })
    .where(eq(consumerRegistrations.consumerId, consumerId));
  await db.delete(pendingRequests).where(eq(pendingRequests.consumerId, consumerId));
  return c.json({ ok: true });
});

/* ------------------------------- WI submit ------------------------------- */

app.post("/request", guard("/request"), async (c) => {
  const parsed = signedTokenRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request", issues: parsed.error.issues }, 400);
  }
  const { payload, mac } = parsed.data;

  // Decode the signed payload to read routing/scope metadata (W never verifies
  // the MAC — the provider does — but it needs consumerId/requestId/issuedAt to route).
  let body;
  try {
    body = decodeRequestPayload(payload);
  } catch {
    return c.json({ error: "Invalid request payload" }, 400);
  }

  // Coarse freshness gate (the provider is the authority; this just avoids queueing junk).
  const t = nowS();
  if (body.issuedAt < t - FRESHNESS_WINDOW_S || body.issuedAt > t + SKEW_S) {
    return c.json({ error: "Stale request" }, 400);
  }

  const db = drizzle(c.env.DB);
  const reg = (await db.select().from(consumerRegistrations).where(
    eq(consumerRegistrations.consumerId, body.consumerId),
  ).limit(1))[
    0
  ];
  if (!reg || reg.revokedAt) return c.json({ error: "Unknown or revoked workload identity" }, 404);

  await db.delete(pendingRequests).where(lt(pendingRequests.receivedAt, t - FRESHNESS_WINDOW_S));
  // A consumer that never gets answered mustn't be able to fill the provider's inbox.
  const queued = await db.select({ id: pendingRequests.requestId }).from(pendingRequests).where(
    eq(pendingRequests.consumerId, body.consumerId),
  ).limit(MAX_PENDING_PER_CONSUMER);
  if (queued.length >= MAX_PENDING_PER_CONSUMER) {
    return c.json({ error: "Too many pending requests for this consumer" }, 429);
  }

  const observedIp = c.req.header("cf-connecting-ip") ?? undefined;
  // Store the verbatim payload+mac so the provider can re-verify the MAC over the same bytes.
  await db
    .insert(pendingRequests)
    .values({
      requestId: body.requestId,
      consumerId: body.consumerId,
      body: payload,
      mac,
      observedIp,
      receivedAt: t,
    })
    .onConflictDoNothing();

  // Best-effort: wake the provider (only if it registered a push subscription).
  const provider =
    (await db.select().from(providers).where(eq(providers.providerId, reg.providerId)).limit(1))[0];
  if (provider?.pushSubscription) {
    c.executionCtx.waitUntil(sendTickle(JSON.parse(provider.pushSubscription), c.env));
  }

  return c.json({ requestId: body.requestId, accepted: true });
});

/* ----------------------------- provider pulls ---------------------------- */

app.get("/pending", async (c) => {
  const provider = await authProvider(c);
  if (!provider) return c.json({ error: "Unauthorized" }, 401);
  const wait = Math.min(Math.max(Number(c.req.query("wait") ?? 0) || 0, 0), MAX_WAIT_S);

  const db = drizzle(c.env.DB);
  const deadline = Date.now() + wait * 1000;
  for (;;) {
    const t = nowS();
    await db.delete(pendingRequests).where(lt(pendingRequests.receivedAt, t - FRESHNESS_WINDOW_S));
    await db.delete(enrollments).where(lt(enrollments.receivedAt, t - ENROLL_TTL_S));

    const mine = await db
      .select({ consumerId: consumerRegistrations.consumerId })
      .from(consumerRegistrations)
      .where(eq(consumerRegistrations.providerId, provider.providerId));
    const consumerIds = mine.map((r) => r.consumerId);
    const reqRows = consumerIds.length
      ? await db.select().from(pendingRequests).where(
        inArray(pendingRequests.consumerId, consumerIds),
      )
      : [];
    const enrollRows = await db
      .select()
      .from(enrollments)
      .where(
        and(eq(enrollments.providerId, provider.providerId), eq(enrollments.status, "pending")),
      );

    if (reqRows.length || enrollRows.length || Date.now() + WAIT_STEP_MS > deadline) {
      return c.json({
        requests: reqRows.map((r) => ({
          signed: { payload: r.body, mac: r.mac },
          observedIp: r.observedIp ?? undefined,
          receivedAt: r.receivedAt,
        })),
        enrollments: enrollRows.map((r) => ({
          enrollId: r.enrollId,
          label: r.label,
          publicKey: r.publicKey,
          observedIp: r.observedIp ?? undefined,
          receivedAt: r.receivedAt,
        })),
      });
    }
    await sleep(WAIT_STEP_MS);
  }
});

app.post("/outcome", async (c) => {
  const provider = await authProvider(c);
  if (!provider) return c.json({ error: "Unauthorized" }, 401);
  const parsed = requestOutcomeSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid outcome", issues: parsed.error.issues }, 400);
  }
  const outcome = parsed.data;

  const db = drizzle(c.env.DB);
  const reg = await ownedWi(db, outcome.consumerId, provider.providerId);
  if (!reg) return c.json({ error: "Unauthorized" }, 401);

  const pending = (
    await db.select().from(pendingRequests).where(eq(pendingRequests.requestId, outcome.requestId))
      .limit(1)
  )[0];

  // Stash the outcome for the WI to poll, and write the audit row.
  await db
    .insert(responses)
    .values({
      requestId: outcome.requestId,
      consumerId: outcome.consumerId,
      outcome: JSON.stringify(outcome),
      createdAt: nowS(),
    })
    .onConflictDoUpdate({
      target: responses.requestId,
      set: { outcome: JSON.stringify(outcome), createdAt: nowS() },
    });

  let scope: unknown = {};
  try {
    if (pending) scope = decodeRequestPayload(pending.body).scope;
  } catch {
    // leave scope as {} if the stored payload is somehow undecodable
  }
  await db.insert(auditLog).values({
    consumerId: outcome.consumerId,
    label: reg.label,
    requestId: outcome.requestId,
    scope: JSON.stringify(scope),
    outcome: outcome.status,
    observedIp: pending?.observedIp ?? undefined,
    detail: outcome.status === "error" ? outcome.detail : undefined,
  });

  if (pending) {
    await db.delete(pendingRequests).where(eq(pendingRequests.requestId, outcome.requestId));
  }
  return c.json({ ok: true });
});

/* ------------------------------ WI polls -------------------------------- */

app.get("/response", async (c) => {
  const consumerId = c.req.query("consumerId");
  const requestId = c.req.query("requestId");
  if (!consumerId || !requestId) return c.json({ error: "consumerId and requestId required" }, 400);

  const db = drizzle(c.env.DB);
  await db.delete(responses).where(lt(responses.createdAt, nowS() - FRESHNESS_WINDOW_S));
  const row = (
    await db.select().from(responses).where(
      and(eq(responses.requestId, requestId), eq(responses.consumerId, consumerId)),
    ).limit(1)
  )[0];

  // No auth: the outcome's ciphertext is encrypt-then-MAC to the WI's PSK, and
  // requestId is an unguessable capability. 202 = not ready yet (keep polling).
  if (!row) return c.json({ status: "pending" }, 202);
  return c.json(JSON.parse(row.outcome));
});

/* ------------------------------- push ----------------------------------- */

// The browser needs the VAPID public key to create a push subscription.
app.get("/push/key", (c) => c.json({ publicKey: c.env.VAPID_PUBLIC_KEY ?? "" }));

/* ------------------------------- audit ---------------------------------- */

app.get("/audit", async (c) => {
  const provider = await authProvider(c);
  if (!provider) return c.json({ error: "Unauthorized" }, 401);

  const limit = Math.min(Number(c.req.query("limit") ?? 20), 100);
  const consumerId = c.req.query("consumerId");
  const db = drizzle(c.env.DB);

  let consumerIds: string[];
  if (consumerId) {
    if (!(await ownedWi(db, consumerId, provider.providerId))) {
      return c.json({ error: "Unknown workload identity" }, 404);
    }
    consumerIds = [consumerId];
  } else {
    consumerIds = (
      await db
        .select({ consumerId: consumerRegistrations.consumerId })
        .from(consumerRegistrations)
        .where(eq(consumerRegistrations.providerId, provider.providerId))
    ).map((r) => r.consumerId);
  }
  if (!consumerIds.length) return c.json([]);

  const rows = await db
    .select()
    .from(auditLog)
    .where(inArray(auditLog.consumerId, consumerIds))
    .orderBy(desc(auditLog.id))
    .limit(limit);

  return c.json(rows.map((r) => ({ ...r, scope: JSON.parse(r.scope) })));
});

export default app;
