import adapterStatic from "@sveltejs/adapter-static";
import { vitePreprocess } from "@sveltejs/vite-plugin-svelte";

// vite.demo.config.ts sets GULLBUR_DEMO_BUILD=1 before the adapter runs.
const demoBuild = process.env.GULLBUR_DEMO_BUILD === "1";
const outDir = demoBuild ? "dist-demo" : "dist";

export default {
  preprocess: vitePreprocess(),
  kit: {
    adapter: adapterStatic({
      pages: outDir,
      assets: outDir,
      fallback: "index.html",
    }),
  },
};
