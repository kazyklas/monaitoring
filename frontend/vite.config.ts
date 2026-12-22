import { fileURLToPath, URL } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Built straight into the Python package, which serves it on the same port as the API.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: {
    outDir: "../src/monaitoring/web",
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    // `npm run dev` against a running monaitoring: MONAITORING_URL=http://127.0.0.1:9130
    proxy: { "/api": { target: process.env.MONAITORING_URL ?? "http://127.0.0.1:9130" } },
  },
});
