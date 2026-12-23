import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

// npm run dev: the page with live reload; the API from a running `holmes-fleet ui` on :8090.
export default defineConfig({
  plugins: [preact()],
  build: {
    target: "es2022",
    cssMinify: true,
    modulePreload: { polyfill: false },
    reportCompressedSize: false,
  },
  server: {
    proxy: { "/api": "http://127.0.0.1:8090" },
  },
});
