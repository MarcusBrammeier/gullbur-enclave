import { defineConfig } from "vite";
import { sveltekit } from "@sveltejs/kit/vite";
import { fileURLToPath } from "node:url";

// adapter-static reads this in svelte.config.js so the demo build lands in
// apps/desktop/dist-demo/ while `npm run build` keeps writing to dist/.
process.env.GULLBUR_DEMO_BUILD = "1";

const demoFile = (name: string): string =>
  fileURLToPath(new URL(`./src/lib/demo/${name}`, import.meta.url));

const VAULT_STUB = demoFile("vault.demo.svelte.ts");
const TRUST_CHIP_STUB = demoFile("TrustChipDemo.svelte");
const ENV_STUB = demoFile("env.demo.ts");
const REHEARSAL_STUB = demoFile("rehearsal.demo.ts");

/**
 * Demo-build aliases. A resolveId hook (rather than a plain `$lib` alias)
 * catches the relative vault imports and dynamic `import('../lib/vault.svelte.ts')`
 * calls that a specifier alias would miss, so IpcClient, ipcWorker and
 * crypto_wasm never enter the module graph.
 */
function gullburDemoAliases() {
  const trustChipStub = TRUST_CHIP_STUB.replace(/\\/g, "/");
  return {
    name: "gullbur-demo-aliases",
    enforce: "pre" as const,
    resolveId(source: string, importer: string | undefined) {
      const id = source.replace(/\\/g, "/");

      // $lib/demo/env -> DEMO_BUILD = true (normal build resolves env.ts).
      if (id === "$lib/demo/env" || /(^|\/)lib\/demo\/env(\.ts)?$/.test(id)) {
        return ENV_STUB;
      }

      // Real vault store (any static, relative or dynamic import) -> demo stub.
      if (/(^|[\/$])lib\/vault\.svelte(\.ts)?$/.test(id)) {
        return VAULT_STUB;
      }

      // TrustChip -> demo wrapper everywhere except the wrapper's own import of
      // the real chip (relative path from src/lib/demo/TrustChipDemo.svelte).
      if (id.endsWith("TrustChip.svelte")) {
        const from = (importer ?? "").replace(/\\/g, "/");
        if (from !== trustChipStub) return TRUST_CHIP_STUB;
      }

      // Rehearsal seed phrase -> empty stub.
      if (
        (id === "./rehearsal" || id === "./rehearsal.ts") &&
        (importer ?? "").replace(/\\/g, "/").endsWith("/src/lib/onboarding/onboardingModel.ts")
      ) {
        return REHEARSAL_STUB;
      }
      if (/(^|\/)onboarding\/rehearsal(\.ts)?$/.test(id)) {
        return REHEARSAL_STUB;
      }

      return null;
    },
  };
}

export default defineConfig({
  plugins: [gullburDemoAliases(), sveltekit()],
  clearScreen: false,
});
