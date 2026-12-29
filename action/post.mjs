import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { platform } from "node:os";

// Keep above the tool's own timeouts so cleanup runs in full.
const STOP_TIMEOUT_MS = 120_000;
const STOP_TIMEOUT_SECONDS = String(Math.ceil(STOP_TIMEOUT_MS / 1000));

function runStop(binary, stateDir) {
  const args = ["stop", "--state-dir", stateDir];
  const os = platform();
  const isWindows = os === "win32";
  const isRoot = isWindows || (typeof process.getuid === "function" && process.getuid() === 0);
  if (isRoot) {
    execFileSync(binary, args, { stdio: "inherit", timeout: STOP_TIMEOUT_MS });
  } else if (os === "linux") {
    execFileSync("sudo", ["-n", "timeout", STOP_TIMEOUT_SECONDS, binary, ...args], {
      stdio: "inherit",
      timeout: STOP_TIMEOUT_MS + 5_000,
    });
  } else {
    // macOS has no GNU timeout; alarm stays set across exec as root.
    execFileSync(
      "sudo",
      [
        "-n",
        "/usr/bin/perl",
        "-e",
        "alarm shift @ARGV; exec { $ARGV[0] } @ARGV or die $!",
        STOP_TIMEOUT_SECONDS,
        binary,
        ...args,
      ],
      { stdio: "inherit", timeout: STOP_TIMEOUT_MS + 5_000 },
    );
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
