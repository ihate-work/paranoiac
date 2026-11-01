import type { Context, Next } from "hono";

/** Largest body any open endpoint accepts. Legit bodies are well under 2 KB. */
export const MAX_BODY_BYTES = 16 * 1024;

const WINDOW_S = 60;

/** Requests per client per minute, for the endpoints anyone can reach. */
export const LIMITS = {
  "/provider/register": 10,
  "/enroll": 20,
  "/request": 60,
  "/providers": 60,
} as const;

/** Max undecided requests one consumer may have queued at the provider. */
export const MAX_PENDING_PER_CONSUMER = 10;

/**
 * Body-size cap + fixed-window rate limit for the open POST endpoints. The
 * window counter lives in D1 so it holds across Worker isolates. Set
 * `RATE_LIMIT_OFF=1` to disable (tests that hammer one endpoint).
 */
export function guard(route: keyof typeof LIMITS) {
  return async (c: Context<{ Bindings: Env }>, next: Next) => {
    const declared = Number(c.req.header("content-length") ?? 0);
    if (declared > MAX_BODY_BYTES) return c.json({ error: "Request too large" }, 413);
    // Also measure what actually arrives (content-length can be absent or wrong).
    // Hono caches the text, so later c.req.json() still works.
    if ((await c.req.text()).length > MAX_BODY_BYTES) {
      return c.json({ error: "Request too large" }, 413);
    }

    if (c.env.RATE_LIMIT_OFF !== "1") {
      const now = Math.floor(Date.now() / 1000);
      const window = now - (now % WINDOW_S);
      const key = `${route}:${c.req.header("cf-connecting-ip") ?? ""}`;
      const row = await c.env.DB.prepare(
        `INSERT INTO rate_limits (key, window_start, count) VALUES (?1, ?2, 1)
         ON CONFLICT(key) DO UPDATE SET
           count = CASE WHEN window_start = ?2 THEN count + 1 ELSE 1 END,
           window_start = ?2
         RETURNING count`,
      ).bind(key, window).first<{ count: number }>();
      if ((row?.count ?? 0) > LIMITS[route]) {
        c.header("retry-after", String(window + WINDOW_S - now));
        return c.json({ error: "Too many requests" }, 429);
      }
      // Opportunistic cleanup so the table stays tiny.
      if (Math.random() < 0.02) {
        c.executionCtx?.waitUntil(
          c.env.DB.prepare("DELETE FROM rate_limits WHERE window_start < ?1")
            .bind(now - 3600).run(),
        );
      }
    }
    await next();
  };
}
