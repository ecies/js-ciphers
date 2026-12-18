import { defineConfig } from "vitest/config";
import { playwright } from "@vitest/browser-playwright";

export default defineConfig({
  // @ecies/ciphers is linked from outside node_modules, so Vite would serve its CommonJS dist
  // to the browser as is; pre-bundling converts it to ESM. Vite's cache doesn't notice a
  // rebuilt dist, so the bundle is rebuilt on every run.
  optimizeDeps: {
    include: ["@ecies/ciphers/aes", "@ecies/ciphers/chacha", "@ecies/ciphers/payload"],
    force: true,
  },
  test: {
    browser: {
      instances: [{ browser: "chromium" }, { browser: "firefox" }, { browser: "webkit" }],
      enabled: true,
      provider: playwright(),
    },
  },
});
