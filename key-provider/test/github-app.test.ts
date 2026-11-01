import { describe, expect, it } from "vitest";
import { withInstalledPermissions } from "../src/providers/github-app";

describe("withInstalledPermissions", () => {
  const installed = {
    metadata: "read",
    contents: "write",
    workflows: "write",
    issues: "write",
    checks: "read",
    administration: "write",
    secrets: "write",
  };

  it("widens a push to what the installation holds, minus the never-auto set", () => {
    expect(withInstalledPermissions({ contents: "write" }, installed)).toEqual({
      contents: "write",
      workflows: "write",
      issues: "write",
      checks: "read",
    });
  });

  it("leaves non-push requests and installs with no permissions alone", () => {
    expect(withInstalledPermissions({ contents: "read" }, installed)).toEqual({ contents: "read" });
    expect(withInstalledPermissions({ contents: "write" }, undefined)).toEqual({ contents: "write" });
  });

  it("never overrides what was requested", () => {
    expect(withInstalledPermissions({ contents: "write", issues: "read" }, installed).issues).toBe("read");
  });
});
