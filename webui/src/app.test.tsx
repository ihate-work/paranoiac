import { render } from "preact";
import { expect, test } from "vitest";
import { App } from "./app";

test("exports a renderable component", () => {
  expect(typeof App).toBe("function");
});

test("preact renders into the jsdom environment", () => {
  const root = document.createElement("div");
  render(<p>ok</p>, root);
  expect(root.textContent).toBe("ok");
});
