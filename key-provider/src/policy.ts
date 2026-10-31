import { type GithubPermissions, githubPermissionsSchema, type Scope } from "@paranoiac/shared";
import { z } from "zod";
import { DEFAULT_GITHUB_PERMISSIONS } from "./providers/github-app";

/**
 * Approval policy for the headless provider (doc/milestone-v0.2 §3).
 * First matching rule wins. A rule matches a request when its consumer
 * (label and/or consumerId pin), provider and repo glob match — and, for `allow`, the
 * requested permissions fit within `maxPermissions`. Pure: no I/O.
 */

export const ruleSchema = z.object({
  /** Consumer label, as the human saw it at enrollment. Omit to match any. */
  label: z.string().optional(),
  /** Pin to one exact consumerId (labels are not unique). */
  consumerId: z.string().optional(),
  provider: z.literal("github-app"),
  /** `owner/repo` globs (`*` wildcards, case-insensitive). */
  repos: z.array(z.string()).default([]),
  /** Ceiling for `allow`; omitted ⇒ only the default `contents: read`. */
  maxPermissions: githubPermissionsSchema.optional(),
  action: z.enum(["allow", "deny"]).default("allow"),
}).strict(); // a typo'd key must fail, not silently widen the rule

export const policySchema = z.object({
  /** For requests no rule matches. `ask` hands them to the REPL (semi-auto). */
  default: z.enum(["deny", "ask"]).default("deny"),
  // `rules:` with nothing under it (e.g. only comments) is YAML null: treat as empty.
  rules: z.preprocess((v) => v ?? undefined, z.array(ruleSchema).default([])),
}).strict();

export type Rule = z.infer<typeof ruleSchema>;
export type Policy = z.infer<typeof policySchema>;

export type PolicyDecision = {
  action: "allow" | "deny" | "ask";
  /** Index of the matching rule, if any. */
  rule?: number;
  reason: string;
};

const LEVEL: Record<string, number> = { read: 1, write: 2, admin: 3 };

export function globToRegExp(glob: string): RegExp {
  const src = glob.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*");
  return new RegExp(`^${src}$`, "i");
}

/** Every requested permission must be granted at least that level by `max`. */
export function permissionsWithin(requested: GithubPermissions, max: GithubPermissions): boolean {
  return Object.entries(requested).every(([k, level]) =>
    (LEVEL[max[k] ?? ""] ?? 0) >= (LEVEL[level] ?? Infinity)
  );
}

function matches(rule: Rule, who: { label: string; consumerId: string }, scope: Scope): boolean {
  if (rule.label !== undefined && rule.label !== who.label) return false;
  if (rule.consumerId !== undefined && rule.consumerId !== who.consumerId) return false;
  if (rule.provider !== scope.provider) return false;
  const slug = `${scope.owner}/${scope.repo}`;
  if (!rule.repos.some((g) => globToRegExp(g).test(slug))) return false;
  if (rule.action === "allow") {
    const requested = scope.permissions ?? DEFAULT_GITHUB_PERMISSIONS;
    const ceiling = rule.maxPermissions ?? (DEFAULT_GITHUB_PERMISSIONS as GithubPermissions);
    if (!permissionsWithin(requested as GithubPermissions, ceiling)) return false;
  }
  return true;
}

export function evaluate(
  policy: Policy,
  who: { label: string; consumerId: string },
  scope: Scope,
): PolicyDecision {
  for (let i = 0; i < policy.rules.length; i++) {
    const rule = policy.rules[i]!;
    if (matches(rule, who, scope)) {
      return { action: rule.action, rule: i, reason: `rule #${i} (${rule.action})` };
    }
  }
  return {
    action: policy.default,
    reason: policy.default === "ask"
      ? "no rule matched; default ask"
      : "no rule matched; default deny",
  };
}
