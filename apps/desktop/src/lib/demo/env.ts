/**
 * Build-time flag for the web demo target.
 *
 * The normal build/test path resolves `$lib/demo/env` to this module (false).
 * `vite.demo.config.ts` resolves the same specifier to `env.demo.ts` (true),
 * so the demo behaviour is compiled in only for `npm run build:demo`.
 */
export const DEMO_BUILD = false;
