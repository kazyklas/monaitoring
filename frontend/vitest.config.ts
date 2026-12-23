import { fileURLToPath, URL } from "node:url";
import { defineConfig } from "vitest/config";

// Kept apart from vite.config.ts, so `npm run build` does not depend on the test tools.
export default defineConfig({
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  test: {
    environment: "jsdom",
    include: ["tests/**/*.test.tsx"],
    maxWorkers: 2,
    // The CI runners can be slow; a test that hangs still fails.
    testTimeout: 30_000,
  },
});
