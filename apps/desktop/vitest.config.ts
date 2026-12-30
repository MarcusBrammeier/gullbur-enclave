import { defineConfig } from "vitest/config";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { fileURLToPath } from "node:url";

const srcLib = fileURLToPath(new URL("./src/lib", import.meta.url));
const appNavigationStub = fileURLToPath(
  new URL("./src/test/stubs/app-navigation.ts", import.meta.url),
);
const appStateStub = fileURLToPath(
  new URL("./src/test/stubs/app-state.ts", import.meta.url),
);

export default defineConfig({
  plugins: [svelte()],
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.ts"],
    setupFiles: ["src/test/setup.ts"],
  },
  resolve: {
    // Force the browser (client) Svelte build so @testing-library/svelte's
    // mount()/render() works — the server build throws lifecycle_function_unavailable.
    conditions: ["browser"],
    // SvelteKit's default $lib alias, needed when a test mounts src/routes/*.
    alias: {
      $lib: srcLib,
      "$app/navigation": appNavigationStub,
      "$app/state": appStateStub,
    },
  },
});
