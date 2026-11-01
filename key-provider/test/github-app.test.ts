import { describe, expect, it } from "vitest";
import { withWorkflowsOnPush } from "../src/providers/github-app";

describe("withWorkflowsOnPush", () => {
  const installed = { contents: "write", workflows: "write" };

  it("adds workflows: write to a push when the installation holds it", () => {
    expect(withWorkflowsOnPush({ contents: "write" }, installed)).toEqual({
      workflows: "write",
      contents: "write",
    });
  });

  it("leaves reads alone, and pushes when the installation lacks workflows", () => {
    expect(withWorkflowsOnPush({ contents: "read" }, installed)).toEqual({ contents: "read" });
    expect(withWorkflowsOnPush({ contents: "write" }, { contents: "write" })).toEqual({ contents: "write" });
    expect(withWorkflowsOnPush({ contents: "write" }, undefined)).toEqual({ contents: "write" });
  });

  it("never overrides what was requested", () => {
    expect(withWorkflowsOnPush({ contents: "write", workflows: "read" }, installed)).toEqual({
      contents: "write",
      workflows: "read",
    });
  });
});
