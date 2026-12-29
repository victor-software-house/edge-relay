import { execFileSync } from "node:child_process";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { appendFileSync, chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { arch, platform, tmpdir } from "node:os";
import { join } from "node:path";

const REPO = "victor-software-house/edge-relay";
const PRESERVE_ENV = "ACTIONS_ID_TOKEN_REQUEST_URL,ACTIONS_ID_TOKEN_REQUEST_TOKEN";
const METADATA_TIMEOUT_MS = 30_000;
const DOWNLOAD_TIMEOUT_MS = 60_000;
const EXTRACT_TIMEOUT_MS = 30_000;
// Keep above the tool's own timeouts so its cleanup runs first.
const STARTUP_TIMEOUT_MS = 180_000;
const STARTUP_TIMEOUT_SECONDS = String(Math.ceil(STARTUP_TIMEOUT_MS / 1000));

function parseHosts(raw) {
  return raw
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function targetSpec() {
  const os = platform();
  const cpu = arch();
  if (os === "linux" && cpu === "x64") {
    return { suffix: "_linux_x64_musl.tar.gz", binName: "edge-relay", archiveExt: "tar.gz" };
  }
  if (os === "linux" && cpu === "arm64") {
    return { suffix: "_linux_arm64_musl.tar.gz", binName: "edge-relay", archiveExt: "tar.gz" };
  }
  if (os === "darwin" && cpu === "arm64") {
    return { suffix: "_macos_arm64.tar.gz", binName: "edge-relay", archiveExt: "tar.gz" };
  }
  if (os === "win32" && cpu === "x64") {
    return { suffix: "_windows_x64.zip", binName: "edge-relay.exe", archiveExt: "zip" };
  }
  throw new Error(`Unsupported platform ${os}/${cpu} for edge-relay`);
}

async function resolveAsset(version, suffix) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "victor-software-house-edge-relay-action",
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  const tag = version === "latest" ? "latest" : `tags/${version.startsWith("v") ? version : `v${version}`}`;
  const apiUrl = `https://api.github.com/repos/${REPO}/releases/${tag}`;
  const resp = await fetch(apiUrl, {
    headers,
    signal: AbortSignal.timeout(METADATA_TIMEOUT_MS),
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch release metadata from ${apiUrl}: ${resp.status}`);
  }
  const release = await resp.json();
  const asset = (release.assets ?? []).find((entry) => entry.name.endsWith(suffix));
  if (!asset) {
    throw new Error(`No release asset ending with ${suffix} in ${release.tag_name ?? version}`);
  }
  return { url: asset.browser_download_url, digest: asset.digest, name: asset.name };
}

function verifySha256(bytes, digest, assetName) {
  if (typeof digest !== "string" || !digest.startsWith("sha256:")) {
    throw new Error(`Release asset ${assetName} is missing a sha256 digest`);
  }
  const expectedHex = digest.slice("sha256:".length);
  if (!/^[0-9a-f]{64}$/i.test(expectedHex)) {
    throw new Error(`Release asset ${assetName} has invalid sha256 digest: ${digest}`);
  }
  const expected = Buffer.from(expectedHex, "hex");
  const actual = createHash("sha256").update(bytes).digest();
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    throw new Error(
      `SHA-256 mismatch for ${assetName}: expected ${expectedHex}, got ${actual.toString("hex")}`,
    );
  }
}

async function ensureBinary(runnerTemp) {
  const explicit = (process.env.INPUT_BINARY_PATH ?? "").trim();
  if (explicit.length > 0) {
    return explicit;
  }
  const spec = targetSpec();
  const version = (process.env.INPUT_VERSION ?? "latest").trim() || "latest";
  const asset = await resolveAsset(version, spec.suffix);
  const binDir = join(runnerTemp, "edge-relay-bin");
  mkdirSync(binDir, { recursive: true });
  const archivePath = join(binDir, `edge-relay.${spec.archiveExt}`);
  const download = await fetch(asset.url, {
    signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
  });
  if (!download.ok) {
    throw new Error(`Failed to download ${asset.url}: ${download.status}`);
  }
  const bytes = Buffer.from(await download.arrayBuffer());
  verifySha256(bytes, asset.digest, asset.name);
  writeFileSync(archivePath, bytes);
  if (spec.archiveExt === "zip") {
    execFileSync("tar", ["-xf", archivePath, "-C", binDir, spec.binName], {
      stdio: "inherit",
      timeout: EXTRACT_TIMEOUT_MS,
    });
  } else {
    execFileSync("tar", ["-xzf", archivePath, "-C", binDir, spec.binName], {
      stdio: "inherit",
      timeout: EXTRACT_TIMEOUT_MS,
    });
  }
  const binPath = join(binDir, spec.binName);
  if (platform() !== "win32") {
    chmodSync(binPath, 0o755);
  }
  return binPath;
}

function appendKv(fileEnv, name, value) {
  const target = process.env[fileEnv];
  if (!target) return;
  const delim = `ghadelimiter_${randomUUID()}`;
  appendFileSync(target, `${name}<<${delim}\n${value}\n${delim}\n`);
}

function runWithOptionalSudo(binary, args) {
  const os = platform();
  const isWindows = os === "win32";
  const isRoot = isWindows || (typeof process.getuid === "function" && process.getuid() === 0);
  if (isRoot) {
    execFileSync(binary, args, { stdio: "inherit", timeout: STARTUP_TIMEOUT_MS });
  } else if (os === "linux") {
    // Run GNU timeout inside sudo so root can signal the child if startup stalls.
    execFileSync(
      "sudo",
      ["-n", `--preserve-env=${PRESERVE_ENV}`, "timeout", STARTUP_TIMEOUT_SECONDS, binary, ...args],
      { stdio: "inherit", timeout: STARTUP_TIMEOUT_MS + 5_000 },
    );
  } else {
    // macOS has no GNU timeout; alarm stays set across exec as root.
    execFileSync(
      "sudo",
      [
        "-n",
        `--preserve-env=${PRESERVE_ENV}`,
        "/usr/bin/perl",
        "-e",
        "alarm shift @ARGV; exec { $ARGV[0] } @ARGV or die $!",
        STARTUP_TIMEOUT_SECONDS,
        binary,
        ...args,
      ],
      { stdio: "inherit", timeout: STARTUP_TIMEOUT_MS + 5_000 },
    );
  }
}

async function main() {
  const issuer = (process.env.INPUT_ISSUER ?? "").trim();
  const hosts = parseHosts(process.env.INPUT_HOSTS ?? "");
  if (!issuer || hosts.length === 0) {
    throw new Error("Both issuer and hosts inputs are required");
  }
  const runnerTemp = process.env.RUNNER_TEMP || tmpdir();
  const stateDir = (process.env.INPUT_STATE_DIR ?? "").trim() || join(runnerTemp, "edge-relay");
  const listenPort = (process.env.INPUT_LISTEN_PORT ?? "443").trim() || "443";
  const jobSession = (process.env.INPUT_JOB_SESSION ?? "").trim();
  const binary = await ensureBinary(runnerTemp);

  appendKv("GITHUB_STATE", "STATE_DIR", stateDir);
  appendKv("GITHUB_STATE", "BINARY_PATH", binary);

  const args = ["start", "--issuer", issuer, "--state-dir", stateDir, "--listen-port", listenPort];
  for (const host of hosts) {
    args.push("--host", host);
  }
  if (jobSession.length > 0) {
    args.push("--job-session", jobSession);
  }

  runWithOptionalSudo(binary, args);

  appendKv("GITHUB_OUTPUT", "state-dir", stateDir);
  appendKv("GITHUB_OUTPUT", "ca-cert", join(stateDir, "ca.crt"));
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
