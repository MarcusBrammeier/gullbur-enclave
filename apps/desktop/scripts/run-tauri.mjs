#!/usr/bin/env node
// Portable Tauri CLI launcher for `npm run tauri:dev` / `tauri:test`.
// Uses xvfb-run only on Linux when no display server is available; on macOS,
// Windows and desktop Linux sessions it invokes the Tauri CLI directly.
import { spawnSync } from "node:child_process";

const args = process.argv.slice(2);
const npx = process.platform === "win32" ? "npx.cmd" : "npx";
const needsXvfb =
  process.platform === "linux" &&
  !process.env.DISPLAY &&
  !process.env.WAYLAND_DISPLAY;

let command = npx;
let commandArgs = ["tauri", ...args];

if (needsXvfb) {
  const probe = spawnSync("xvfb-run", ["--help"], { stdio: "ignore" });
  if (probe.error || probe.status !== 0) {
    console.error(
      "tauri:dev needs a display. Install xvfb (xvfb-run not found) or run with DISPLAY set."
    );
    process.exit(1);
  }
  command = "xvfb-run";
  commandArgs = [
    "--auto-servernum",
    "--server-args=-screen 0 1280x720x24",
    npx,
    "tauri",
    ...args,
  ];
}

const result = spawnSync(command, commandArgs, {
  stdio: "inherit",
  env: process.env,
});
if (result.error) {
  console.error(`failed to launch ${command}: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
