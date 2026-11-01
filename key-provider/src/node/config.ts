import { readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { isSeq, parseDocument } from "yaml";
import { z } from "zod";
import {
  createGithubAppProvider,
  type FetchLike,
  policySchema,
  type ProviderRegistry,
} from "../index";

const githubAppConfigSchema = z.object({
  type: z.literal("github-app"),
  appId: z.coerce.string().min(1),
  /** Path to the App's private key PEM. Re-read on every mint. */
  privateKey: z.string().min(1),
  /** Override for tests / GitHub Enterprise Server. */
  apiBase: z.string().url().optional(),
}).strict();

/** An omitted `type` defaults to the instance name. */
function withDefaultType(providers: unknown): unknown {
  if (providers === null || typeof providers !== "object") return providers;
  return Object.fromEntries(
    Object.entries(providers).map(([name, v]) => [
      name,
      v !== null && typeof v === "object" && !("type" in v) ? { type: name, ...v } : v,
    ]),
  );
}

export const configSchema = z.object({
  /** Base URL of the relay (W). Read at startup. */
  relay: z.string().url(),
  /** State file path (identity, pull-token, enrolled consumers). Default: next to the config. */
  state: z.string().optional(),
  mode: z.enum(["manual", "auto"]).default("manual"),
  /** Shown to consumers that list the relay's providers (only if `public`). */
  name: z.string().min(1).max(64).optional(),
  /** List this provider on the relay (`GET /providers`) so `paranoiac register --relay URL` can find it. Default: no. */
  public: z.boolean().default(false),
  /**
   * Named provider instances: `providers: { <name>: { type: github-app, … } }`.
   * `type` defaults to the name, so `github-app: { appId, … }` still works.
   */
  providers: z.preprocess(
    (v) => withDefaultType(v ?? undefined),
    z.record(
      z.string().min(1),
      z.discriminatedUnion("type", [githubAppConfigSchema]),
    ).default({}),
  ),
  policy: z.preprocess((v) => v ?? undefined, policySchema.default({})),
}).strict();

export type Config = z.infer<typeof configSchema>;

export interface Loaded {
  config: Config;
  /** Set when the file on disk is currently unusable; `config` is then the last good one. */
  error?: string;
}

/**
 * The config file, re-read and re-validated on **every** call to `load()` so
 * policy and key-path edits take effect without a restart. A bad edit keeps the
 * last good config *for provider setup* but is reported via `error`, which the
 * daemon turns into fail-closed decisions (never silently keep an old allow).
 */
export class ConfigSource {
  private last?: Config;

  constructor(readonly path: string) {}

  get dir(): string {
    return dirname(resolve(this.path));
  }

  /** `~` and paths relative to the config file's directory. */
  resolvePath(p: string): string {
    if (p === "~" || p.startsWith("~/")) return join(homedir(), p.slice(1));
    return isAbsolute(p) ? p : resolve(this.dir, p);
  }

  statePath(config: Config): string {
    return config.state
      ? this.resolvePath(config.state)
      : join(this.dir, "key-provider.state.json");
  }

  load(): Loaded {
    try {
      const raw = parseDocument(readFileSync(this.path, "utf8"));
      if (raw.errors.length) throw new Error(raw.errors.map((e) => e.message).join("; "));
      this.last = configSchema.parse(raw.toJS() ?? {});
      return { config: this.last };
    } catch (err) {
      const error = err instanceof z.ZodError
        ? err.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ")
        : err instanceof Error
        ? err.message
        : String(err);
      if (!this.last) throw new Error(`config ${this.path}: ${error}`);
      return { config: this.last, error };
    }
  }

  /**
   * Append a harmless stub rule (matches nothing: empty `repos`) for a newly
   * enrolled label, so there is something to edit. Preserves comments.
   * Returns false if a rule for the label already exists or the file is unusable.
   */
  appendStubRule(label: string): boolean {
    try {
      const doc = parseDocument(readFileSync(this.path, "utf8"));
      if (doc.errors.length) return false;
      const rules = doc.getIn(["policy", "rules"]);
      if (
        isSeq(rules) && (rules.toJSON() as { label?: string }[]).some((r) => r?.label === label)
      ) return false;
      if (!isSeq(rules)) doc.setIn(["policy", "rules"], doc.createNode([])); // absent, or `rules:` left empty
      const rule = doc.createNode({ label, provider: "github-app", repos: [], action: "allow" });
      (rule as { commentBefore?: string }).commentBefore =
        ` stub for newly enrolled "${label}": list repos to allow`;
      doc.addIn(["policy", "rules"], rule);
      writeFileSync(this.path, String(doc));
      return true;
    } catch {
      return false;
    }
  }
}

/** Warn (once per message, via `warn`) when a secret file is group/world accessible. */
export function readSecretFile(path: string, warn: (msg: string) => void): string {
  const mode = statSync(path).mode & 0o777;
  if (mode & 0o077) {
    warn(`${path} is accessible by group/others (mode ${mode.toString(8)}); chmod 600 it`);
  }
  return readFileSync(path, "utf8");
}

export function buildProviders(
  config: Config,
  source: ConfigSource,
  opts: { fetch?: FetchLike; warn: (msg: string) => void },
): ProviderRegistry {
  const out: ProviderRegistry = {};
  for (const [name, p] of Object.entries(config.providers)) {
    // The request scope names a provider *type*, so one instance per type for now.
    if (out[p.type]) {
      throw new Error(
        `providers.${name}: a second ${p.type} provider; only one per type is supported yet`,
      );
    }
    const keyPath = source.resolvePath(p.privateKey);
    out[p.type] = createGithubAppProvider({
      appId: p.appId,
      readPrivateKey: () => readSecretFile(keyPath, opts.warn),
      apiBase: p.apiBase,
      fetch: opts.fetch,
    });
  }
  return out;
}
