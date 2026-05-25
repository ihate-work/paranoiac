import { expect, test } from "vitest";
import { tokenRequestSchema } from "./index";

test("accepts a valid github-app token request", () => {
  const result = tokenRequestSchema.safeParse({
    provider: "github-app",
    owner: "acme",
    repo: "widgets",
  });
  expect(result.success).toBe(true);
});

test("rejects an unknown provider", () => {
  const result = tokenRequestSchema.safeParse({
    provider: "nope",
    owner: "acme",
    repo: "widgets",
  });
  expect(result.success).toBe(false);
});

test("rejects a github-app request missing repo", () => {
  const result = tokenRequestSchema.safeParse({
    provider: "github-app",
    owner: "acme",
  });
  expect(result.success).toBe(false);
});
