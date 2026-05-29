import {
  decodeRequestPayload,
  requestOutcomeSchema,
  signedTokenRequestSchema,
  wiDeregistrationSchema,
  wiRegistrationSchema,
} from "@paranoiac/shared";
import { and, desc, eq, lt } from "drizzle-orm";
import { drizzle } from "drizzle-orm/d1";
import { Hono } from "hono";
import { randomToken, sha256hex } from "./crypto";
import { auditLog, pendingRequests, responses, wiRegistrations } from "./db/schema";
import { sendTickle } from "./push";

/**
 * paranoiac Worker (W): a *blind* relay between workload identities (WI) and the
 * handheld approver (H). W never holds the PEM, app-JWT, PSK, or plaintext token.
 *
 *   WI → POST /request            (HMAC-signed; W can't forge or read secrets)
 *   H  → GET  /pending            (pull-token auth; W tickles H via WebPush)
 *   H  → POST /outcome            (pull-token auth; ciphertext is opaque to W)
 *   WI → GET  /response           (capability via unguessable requestId)
 *   H  → POST /wi/register        (issues a pull-token; stores push subscription)
 *   H  → POST /wi/revoke          (pull-token auth)
 *   H  → GET  /audit              (pull-token auth)
 */

/** Requests/responses older than this (seconds) are pruned and rejected. */
const FRESHNESS_WINDOW_S = 300;
/** Tolerated forward clock skew for issuedAt. */
const SKEW_S = 60;

type Ctx = { Bindings: Env };

const app = new Hono<Ctx>();

const nowS = () => Math.floor(Date.now() / 1000);

/** Resolve and authenticate H for a wiId via the Bearer pull-token. */
async function authWi(c: { env: Env; req: { header(n: string): string | undefined } }, wiId: string) {
  const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
  if (!bearer) return null;
  const db = drizzle(c.env.DB);
  const reg = (await db.select().from(wiRegistrations).where(eq(wiRegistrations.wiId, wiId)).limit(1))[0];
  if (!reg || reg.revokedAt) return null;
  const hash = await sha256hex(bearer);
  // length-equal compare; hashes are fixed-width hex so this is constant-ish.
  return hash === reg.pullTokenHash ? reg : null;
}

/* ----------------------------- registration ----------------------------- */

app.post("/wi/register", async (c) => {
  const parsed = wiRegistrationSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Invalid registration", issues: parsed.error.issues }, 400);
  const { wiId, label, pushSubscription } = parsed.data;

  const db = drizzle(c.env.DB);
  const pullToken = randomToken();
  const pullTokenHash = await sha256hex(pullToken);

  // Upsert: re-registering a wiId rotates its pull-token and clears revocation.
  await db
    .insert(wiRegistrations)
    .values({ wiId, label, pushSubscription: JSON.stringify(pushSubscription), pullTokenHash, revokedAt: null })
    .onConflictDoUpdate({
      target: wiRegistrations.wiId,
      set: { label, pushSubscription: JSON.stringify(pushSubscription), pullTokenHash, revokedAt: null },
    });

  // Returned once; H stores it in the vault. W keeps only the hash.
  return c.json({ wiId, pullToken });
});

app.post("/wi/revoke", async (c) => {
  const parsed = wiDeregistrationSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Invalid request" }, 400);
  const { wiId } = parsed.data;
  if (!(await authWi(c, wiId))) return c.json({ error: "Unauthorized" }, 401);

  const db = drizzle(c.env.DB);
  await db
    .update(wiRegistrations)
    .set({ revokedAt: new Date().toISOString() })
    .where(eq(wiRegistrations.wiId, wiId));
  await db.delete(pendingRequests).where(eq(pendingRequests.wiId, wiId));
  return c.json({ ok: true });
});

/* ------------------------------- WI submit ------------------------------- */

app.post("/request", async (c) => {
  const parsed = signedTokenRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Invalid request", issues: parsed.error.issues }, 400);
  const { payload, mac } = parsed.data;

  // Decode the signed payload to read routing/scope metadata (W never verifies
  // the MAC — that's H's job — but it needs wiId/requestId/issuedAt to route).
  let body;
  try {
    body = decodeRequestPayload(payload);
  } catch {
    return c.json({ error: "Invalid request payload" }, 400);
  }

  // Coarse freshness gate (H is the authority; this just avoids queueing junk).
  const t = nowS();
  if (body.issuedAt < t - FRESHNESS_WINDOW_S || body.issuedAt > t + SKEW_S) {
    return c.json({ error: "Stale request" }, 400);
  }

  const db = drizzle(c.env.DB);
  const reg = (await db.select().from(wiRegistrations).where(eq(wiRegistrations.wiId, body.wiId)).limit(1))[0];
  if (!reg || reg.revokedAt) return c.json({ error: "Unknown or revoked workload identity" }, 404);

  const observedIp = c.req.header("cf-connecting-ip") ?? undefined;
  // Store the verbatim payload+mac so H can re-verify the MAC over the same bytes.
  await db
    .insert(pendingRequests)
    .values({ requestId: body.requestId, wiId: body.wiId, body: payload, mac, observedIp, receivedAt: t })
    .onConflictDoNothing();

  // Best-effort: wake H to come approve. Failure never blocks the WI.
  c.executionCtx.waitUntil(sendTickle(JSON.parse(reg.pushSubscription), c.env));

  return c.json({ requestId: body.requestId, accepted: true });
});

/* ------------------------------- H pulls -------------------------------- */

app.get("/pending", async (c) => {
  const wiId = c.req.query("wiId");
  if (!wiId) return c.json({ error: "wiId required" }, 400);
  if (!(await authWi(c, wiId))) return c.json({ error: "Unauthorized" }, 401);

  const db = drizzle(c.env.DB);
  await db.delete(pendingRequests).where(lt(pendingRequests.receivedAt, nowS() - FRESHNESS_WINDOW_S));
  const rows = await db.select().from(pendingRequests).where(eq(pendingRequests.wiId, wiId));

  return c.json(
    rows.map((r) => ({
      signed: { payload: r.body, mac: r.mac },
      observedIp: r.observedIp ?? undefined,
      receivedAt: r.receivedAt,
    })),
  );
});

app.post("/outcome", async (c) => {
  const parsed = requestOutcomeSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Invalid outcome", issues: parsed.error.issues }, 400);
  const outcome = parsed.data;
  if (!(await authWi(c, outcome.wiId))) return c.json({ error: "Unauthorized" }, 401);

  const db = drizzle(c.env.DB);
  const pending = (
    await db.select().from(pendingRequests).where(eq(pendingRequests.requestId, outcome.requestId)).limit(1)
  )[0];

  // Stash the outcome for the WI to poll, and write the audit row.
  await db
    .insert(responses)
    .values({ requestId: outcome.requestId, wiId: outcome.wiId, outcome: JSON.stringify(outcome), createdAt: nowS() })
    .onConflictDoUpdate({
      target: responses.requestId,
      set: { outcome: JSON.stringify(outcome), createdAt: nowS() },
    });

  const reg = (await db.select().from(wiRegistrations).where(eq(wiRegistrations.wiId, outcome.wiId)).limit(1))[0];
  let scope: unknown = {};
  try {
    if (pending) scope = decodeRequestPayload(pending.body).scope;
  } catch {
    // leave scope as {} if the stored payload is somehow undecodable
  }
  await db.insert(auditLog).values({
    wiId: outcome.wiId,
    label: reg?.label,
    requestId: outcome.requestId,
    scope: JSON.stringify(scope),
    outcome: outcome.status,
    observedIp: pending?.observedIp ?? undefined,
    detail: outcome.status === "error" ? outcome.detail : undefined,
  });

  if (pending) await db.delete(pendingRequests).where(eq(pendingRequests.requestId, outcome.requestId));
  return c.json({ ok: true });
});

/* ------------------------------ WI polls -------------------------------- */

app.get("/response", async (c) => {
  const wiId = c.req.query("wiId");
  const requestId = c.req.query("requestId");
  if (!wiId || !requestId) return c.json({ error: "wiId and requestId required" }, 400);

  const db = drizzle(c.env.DB);
  await db.delete(responses).where(lt(responses.createdAt, nowS() - FRESHNESS_WINDOW_S));
  const row = (
    await db.select().from(responses).where(and(eq(responses.requestId, requestId), eq(responses.wiId, wiId))).limit(1)
  )[0];

  // No auth: the outcome's ciphertext is AES-GCM to the WI's PSK, and requestId
  // is an unguessable capability. 202 = not ready yet (keep polling).
  if (!row) return c.json({ status: "pending" }, 202);
  return c.json(JSON.parse(row.outcome));
});

/* ------------------------------- push ----------------------------------- */

// The browser needs the VAPID public key to create a push subscription.
app.get("/push/key", (c) => c.json({ publicKey: c.env.VAPID_PUBLIC_KEY ?? "" }));

/* ------------------------------- audit ---------------------------------- */

app.get("/audit", async (c) => {
  const wiId = c.req.query("wiId");
  if (!wiId) return c.json({ error: "wiId required" }, 400);
  if (!(await authWi(c, wiId))) return c.json({ error: "Unauthorized" }, 401);

  const limit = Math.min(Number(c.req.query("limit") ?? 20), 100);
  const db = drizzle(c.env.DB);
  const rows = await db
    .select()
    .from(auditLog)
    .where(eq(auditLog.wiId, wiId))
    .orderBy(desc(auditLog.id))
    .limit(limit);

  return c.json(rows.map((r) => ({ ...r, scope: JSON.parse(r.scope) })));
});

export default app;
