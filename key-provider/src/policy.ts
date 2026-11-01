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
  /**
   * For requests no rule matches. `ask` hands them to the REPL (semi-auto); `allow` mints
   * everything no rule denies (full auto, in auto mode) — a dangerous setting, never the default.
   */
  default: z.enum(["deny", "ask", "allow"]).default("deny"),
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
  /** Every step taken to get here, one line each: the rules tried, then the default. */
  trace: string[];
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

function describeRule(rule: Rule, i: number): string {
  const who = [
    rule.label !== undefined ? `label=${rule.label}` : undefined,
    rule.consumerId !== undefined ? `consumerId=${rule.consumerId}` : undefined,
  ].filter(Boolean).join(" ") || "any consumer";
  return `rule #${i} (${rule.action}; ${who}; repos ${rule.repos.join(",") || "(none)"})`;
}

/** `undefined` if the rule matches, else the first reason it does not. */
function mismatch(
  rule: Rule,
  who: { label: string; consumerId: string },
  scope: Scope,
): string | undefined {
  if (rule.label !== undefined && rule.label !== who.label) {
    return `label is "${who.label}", not "${rule.label}"`;
  }
  if (rule.consumerId !== undefined && rule.consumerId !== who.consumerId) {
    return `consumerId is ${who.consumerId}`;
  }
  if (rule.provider !== scope.provider) return `provider is ${scope.provider}`;
  const slug = `${scope.owner}/${scope.repo}`;
  if (!rule.repos.some((g) => globToRegExp(g).test(slug))) return `repo ${slug} not in its repos`;
  if (rule.action === "allow") {
    const requested = (scope.permissions ?? DEFAULT_GITHUB_PERMISSIONS) as GithubPermissions;
    const ceiling = rule.maxPermissions ?? (DEFAULT_GITHUB_PERMISSIONS as GithubPermissions);
    if (!permissionsWithin(requested, ceiling)) {
      return `permissions ${fmtPerms(requested)} exceed its ceiling ${fmtPerms(ceiling)}`;
    }
  }
  return undefined;
}

const fmtPerms = (p: GithubPermissions) =>
  Object.entries(p).map(([k, v]) => `${k}=${v}`).join(",") || "(none)";

export function evaluate(
  policy: Policy,
  who: { label: string; consumerId: string },
  scope: Scope,
): PolicyDecision {
  const trace: string[] = [];
  for (let i = 0; i < policy.rules.length; i++) {
    const rule = policy.rules[i]!;
    const why = mismatch(rule, who, scope);
    if (why === undefined) {
      trace.push(`${describeRule(rule, i)}: match → ${rule.action}`);
      return { action: rule.action, rule: i, reason: `rule #${i} (${rule.action})`, trace };
    }
    trace.push(`${describeRule(rule, i)}: no — ${why}`);
  }
  trace.push(
    policy.rules.length
      ? `no rule matched → default ${policy.default}`
      : `no rules → default ${policy.default}`,
  );
  return {
    action: policy.default,
    reason: `no rule matched; default ${policy.default}`,
    trace,
  };
}
