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
    // Allow ?raw-importing the canonical cli/paranoiac template (repo root).
    fs: { allow: [".."] },
    // Proxy the relay endpoints to the local Worker (wrangler dev on :8787).
    proxy: Object.fromEntries(
      ["/wi", "/request", "/pending", "/outcome", "/response", "/audit", "/push"].map((p) => [p, "http://localhost:8787"]),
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
