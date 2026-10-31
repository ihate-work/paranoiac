import preact from "@preact/preset-vite";
import { defineConfig } from "vitest/config";

// PrimeReact targets React; alias to preact/compat.
export default defineConfig({
  plugins: [preact()],
  resolve: {
    alias: {
      "react/jsx-runtime": "preact/jsx-runtime",
      "react/jsx-dev-runtime": "preact/jsx-runtime",
      "react-dom/test-utils": "preact/test-utils",
      "react-dom": "preact/compat",
      react: "preact/compat",
    },
    dedupe: ["preact", "preact/compat"],
  },
  server: {
    // Hosts served through `tailscale serve` (MagicDNS names). Vite 6 rejects
    // unknown Host headers with 403; the leading dot matches any *.ts.net host.
    allowedHosts: [".ts.net"],
    // Workspace packages (shared, key-provider) are consumed as TS source from the repo root.
    fs: { allow: [".."] },
    // Proxy the relay endpoints to the local Worker (wrangler dev on :8787).
    proxy: Object.fromEntries(
      [
        "/provider",
        "/enroll",
        "/consumer",
        "/request",
        "/pending",
        "/outcome",
        "/response",
        "/audit",
        "/push",
      ].map((p) => [p, "http://localhost:8787"]),
    ),
  },
  test: {
    environment: "jsdom",
    server: {
      deps: {
        inline: [/primereact/],
      },
    },
  },
});
