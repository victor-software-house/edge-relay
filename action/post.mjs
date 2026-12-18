import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { platform } from "node:os";

function runStop(binary, stateDir) {
  const args = ["stop", "--state-dir", stateDir];
  const isWindows = platform() === "win32";
  const isRoot = isWindows || (typeof process.getuid === "function" && process.getuid() === 0);
  if (isRoot) {
    execFileSync(binary, args, { stdio: "inherit" });
  } else {
    execFileSync("sudo", [binary, ...args], { stdio: "inherit" });
  }
}

function main() {
  const stateDir = (process.env.STATE_STATE_DIR ?? "").trim();
  const binary = (process.env.STATE_BINARY_PATH ?? "").trim();
  if (!stateDir || !binary || !existsSync(stateDir)) {
    return;
  }
  runStop(binary, stateDir);
}

try {
  main();
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
