import { tokenRequestSchema } from "@paranoiac/shared";
import { drizzle } from "drizzle-orm/d1";
import { Hono } from "hono";
import { auditLog } from "./db/schema";
import { githubAppProvider } from "./providers/github-app";
import type { Provider } from "./providers/types";

const providers = new Map<string, Provider>([
  [githubAppProvider.id, githubAppProvider as Provider],
]);

const app = new Hono<{ Bindings: Env }>();

app.post("/token", async (c) => {
  const db = drizzle(c.env.DB);
  const caller = c.req.header("cf-connecting-ip") ?? "unknown";

  const parsed = tokenRequestSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request", issues: parsed.error.issues }, 400);
  }
  const req = parsed.data;

  // TODO: authenticate the caller (allowlist / WebAuthn) before minting.

  const provider = providers.get(req.provider);
  if (!provider) {
    return c.json({ error: `Unknown provider '${req.provider}'` }, 400);
  }

  try {
    const res = await provider.mint(req, c.env);
    await db.insert(auditLog).values({
      provider: req.provider,
      caller,
      scope: JSON.stringify(req),
      outcome: "issued",
    });
    return c.json(res);
  } catch (err) {
    await db.insert(auditLog).values({
      provider: req.provider,
      caller,
      scope: JSON.stringify(req),
      outcome: "error",
      detail: err instanceof Error ? err.message : String(err),
    });
    return c.json({ error: "Failed to mint token" }, 502);
  }
});

export default app;
