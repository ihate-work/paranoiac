import type { Browser } from "puppeteer-core";
import { createServer, type ViteDevServer } from "vite";
import { afterAll, beforeAll, expect, test } from "vitest";
import { launchChrome } from "./chrome";

let server: ViteDevServer;
let browser: Browser;
let baseUrl: string;

beforeAll(async () => {
  server = await createServer({ server: { port: 0 } });
  await server.listen();
  const url = server.resolvedUrls?.local?.[0];
  if (!url) throw new Error("vite did not report a local URL");
  baseUrl = url;
  browser = await launchChrome();
});

afterAll(async () => {
  await browser?.close();
  await server?.close();
});

test("renders the app shell in a real browser", async () => {
  const page = await browser.newPage();
  await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
  await page.waitForFunction(
    () => document.body.textContent?.includes("Enroll this device"),
  );
  const text = await page.evaluate(() => document.body.textContent ?? "");
  expect(text).toContain("Enroll this device");
  await page.close();
});
