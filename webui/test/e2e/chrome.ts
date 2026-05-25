import {
  Browser,
  computeExecutablePath,
  detectBrowserPlatform,
  install,
  resolveBuildId,
} from "@puppeteer/browsers";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer, { type Browser as PuppeteerBrowser } from "puppeteer-core";

// Same in-repo locations the MCP launcher uses, so the pinned Chrome download
// and profile are shared (see scripts/start-devtools-mcp.sh).
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const cacheDir = path.join(repoRoot, ".chrome", "cache");
const profileDir = path.join(repoRoot, ".chrome", "profile");

const FULL_VERSION = /^\d+\.\d+\.\d+\.\d+$/;

function isHeadless(): boolean {
  const v = (process.env.HEADLESS ?? "").toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

/** Ensure the pinned Chrome is installed in the shared cache and return its path. */
export async function resolveChromeExecutable(): Promise<string> {
  const platform = detectBrowserPlatform();
  if (!platform) throw new Error("could not detect a supported browser platform");

  const tag = process.env.CHROME_VERSION ?? "stable";
  const buildId = FULL_VERSION.test(tag)
    ? tag
    : await resolveBuildId(Browser.CHROME, platform, tag);

  await install({ browser: Browser.CHROME, buildId, cacheDir });
  return computeExecutablePath({ browser: Browser.CHROME, buildId, cacheDir });
}

/** Launch the pinned Chrome against the in-repo profile. Headed unless HEADLESS is set. */
export async function launchChrome(): Promise<PuppeteerBrowser> {
  const executablePath = await resolveChromeExecutable();
  return puppeteer.launch({
    executablePath,
    headless: isHeadless(),
    userDataDir: profileDir,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
}
