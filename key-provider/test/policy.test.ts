import type { Scope } from "@paranoiac/shared";
import { expect, test } from "vitest";
import { evaluate, globToRegExp, permissionsWithin, policySchema } from "../src";

const scope = (
  repo: string,
  permissions?: Record<string, "read" | "write" | "admin">,
  owner = "acme",
): Scope => ({
  provider: "github-app",
  owner,
  repo,
  ...(permissions ? { permissions } : {}),
});
const who = { label: "devbox", consumerId: "c_aaaaaaaaaaaa" };
const policy = (p: unknown) => policySchema.parse(p);

test("globs: wildcard, case-insensitive, anchored, regex chars literal", () => {
  expect(globToRegExp("acme/*").test("ACME/widgets")).toBe(true);
  expect(globToRegExp("acme/w*").test("acme/gadgets")).toBe(false);
  expect(globToRegExp("a.me/x").test("acme/x")).toBe(false);
  expect(globToRegExp("acme/x").test("acme/xy")).toBe(false);
});

test("permission ordering", () => {
  expect(permissionsWithin({ contents: "read" }, { contents: "write" })).toBe(true);
  expect(permissionsWithin({ contents: "write" }, { contents: "read" })).toBe(false);
  expect(permissionsWithin({ issues: "read" }, { contents: "admin" })).toBe(false);
  expect(permissionsWithin({}, {})).toBe(true);
});

test("default is deny with no rules; `ask` default is honoured", () => {
  expect(evaluate(policy({}), who, scope("w")).action).toBe("deny");
  expect(evaluate(policy({ default: "ask" }), who, scope("w")).action).toBe("ask");
});

test("allow rule by label + repo glob, read-only by default", () => {
  const p = policy({ rules: [{ label: "devbox", provider: "github-app", repos: ["acme/*"] }] });
  expect(evaluate(p, who, scope("widgets")).action).toBe("allow");
  expect(evaluate(p, who, scope("widgets", { contents: "write" })).action).toBe("deny"); // exceeds implicit ceiling
  expect(evaluate(p, who, scope("x", undefined, "other")).action).toBe("deny");
  expect(evaluate(p, { ...who, label: "other" }, scope("widgets")).action).toBe("deny");
});

test("maxPermissions lifts the ceiling; exceeding it falls through to later rules / default", () => {
  const p = policy({
    default: "ask",
    rules: [{
      label: "devbox",
      provider: "github-app",
      repos: ["acme/*"],
      maxPermissions: { contents: "write" },
    }],
  });
  expect(evaluate(p, who, scope("w", { contents: "write" })).action).toBe("allow");
  expect(evaluate(p, who, scope("w", { contents: "admin" })).action).toBe("ask");
  expect(evaluate(p, who, scope("w", { contents: "read", issues: "read" })).action).toBe("ask");
});

test("first match wins: an explicit deny before a broad allow", () => {
  const p = policy({
    rules: [
      { provider: "github-app", repos: ["acme/secret"], action: "deny" },
      { provider: "github-app", repos: ["acme/*"] },
    ],
  });
  expect(evaluate(p, who, scope("secret"))).toMatchObject({ action: "deny", rule: 0 });
  expect(evaluate(p, who, scope("other"))).toMatchObject({ action: "allow", rule: 1 });
});

test("a consumer pin disambiguates same-label consumers", () => {
  const p = policy({
    rules: [{
      label: "devbox",
      consumerId: "c_aaaaaaaaaaaa",
      provider: "github-app",
      repos: ["acme/*"],
    }],
  });
  expect(evaluate(p, who, scope("w")).action).toBe("allow");
  expect(evaluate(p, { ...who, consumerId: "c_bbbbbbbbbbbb" }, scope("w")).action).toBe("deny");
});

test("the stub rule (empty repos) matches nothing", () => {
  const p = policy({ rules: [{ label: "devbox", provider: "github-app", repos: [] }] });
  expect(evaluate(p, who, scope("w")).action).toBe("deny");
});

test("schema rejects an unknown provider / action", () => {
  expect(policySchema.safeParse({ rules: [{ provider: "aws", repos: [] }] }).success).toBe(false);
  expect(policySchema.safeParse({ rules: [{ provider: "github-app", action: "maybe" }] }).success)
    .toBe(false);
});

test("unknown keys are rejected instead of silently ignored", async () => {
  const { configSchema } = await import("../src/node/config");
  const base = { relay: "http://r.test" };
  expect(configSchema.safeParse(base).success).toBe(true);
  // a free-form provider name, a top-level typo, and a misspelled rule key must all fail
  expect(configSchema.safeParse({ ...base, providers: { "my-app": { appId: "1" } } }).success)
    .toBe(false); // no type, and the name is not a known type
  expect(
    configSchema.safeParse({
      ...base,
      providers: { "ihate-cred": { type: "github-app", appId: 1, privateKey: "k.pem" } },
    }).success,
  ).toBe(true); // named instance
  expect(
    configSchema.safeParse({
      ...base,
      providers: { "github-app": { appId: 1, privateKey: "k.pem" } },
    })
      .success,
  ).toBe(true); // type defaults to the name
  expect(configSchema.safeParse({ ...base, polcy: {} }).success).toBe(false);
  expect(
    configSchema.safeParse({
      ...base,
      policy: { rules: [{ provider: "github-app", consumer: "c_x", repos: ["a/b"] }] },
    }).success,
  ).toBe(false);
});

test("default allow mints what no rule denies; the trace lists every step", () => {
  const p = policy({
    default: "allow",
    rules: [{ label: "devbox", provider: "github-app", repos: ["acme/secret"], action: "deny" }],
  });
  const d = evaluate(p, who, scope("w"));
  expect(d).toMatchObject({ action: "allow", reason: "no rule matched; default allow" });
  expect(d.trace).toHaveLength(2);
  expect(d.trace[0]).toContain("rule #0");
  expect(d.trace[0]).toContain("not in its repos");
  expect(d.trace[1]).toBe("no rule matched → default allow");
  expect(evaluate(p, who, scope("secret")).action).toBe("deny");
  expect(evaluate(policy({ default: "allow" }), who, scope("w")).trace).toEqual(["no rules → default allow"]);
});
