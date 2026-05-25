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
    proxy: {
      "/token": "http://localhost:8787",
    },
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
