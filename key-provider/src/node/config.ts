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

export const configSchema = z.object({
  /** Base URL of the relay (W). Read at startup. */
  relay: z.string().url(),
  /** State file path (identity, pull-token, enrolled consumers). Default: next to the config. */
  state: z.string().optional(),
  mode: z.enum(["manual", "auto"]).default("manual"),
  providers: z.preprocess(
    (v) => v ?? undefined,
    z
      .object({
        "github-app": z
          .object({
            appId: z.coerce.string().min(1),
            /** Path to the App's private key PEM. Re-read on every mint. */
            privateKey: z.string().min(1),
            /** Override for tests / GitHub Enterprise Server. */
            apiBase: z.string().url().optional(),
          })
          .optional(),
      })
      .strict() // provider keys are fixed ids (`github-app`), not free-form names
      .default({}),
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
  const gh = config.providers["github-app"];
  if (gh) {
    const keyPath = source.resolvePath(gh.privateKey);
    out["github-app"] = createGithubAppProvider({
      appId: gh.appId,
      readPrivateKey: () => readSecretFile(keyPath, opts.warn),
      apiBase: gh.apiBase,
      fetch: opts.fetch,
    });
  }
  return out;
}
