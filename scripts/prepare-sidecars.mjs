#!/usr/bin/env node
// Builds termquorumd and the termquorum CLI in release mode and copies them to
// apps/desktop/src-tauri/binaries/ under the names Tauri expects for bundled
// sidecars: <name>-<target triple>[.exe]. The installer then places both next
// to the desktop app, where the app looks for termquorumd.
//
// Usage: node scripts/prepare-sidecars.mjs [--target <triple>]

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, chmodSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const targetFlag = args.indexOf("--target");
const explicitTarget = targetFlag >= 0 ? args[targetFlag + 1] : undefined;

function hostTriple() {
  const out = execFileSync("rustc", ["-vV"], { encoding: "utf8" });
  const line = out.split("\n").find((l) => l.startsWith("host:"));
  if (!line) throw new Error("rustc -vV did not report a host triple");
  return line.slice("host:".length).trim();
}

const triple = explicitTarget ?? hostTriple();
const exe = triple.includes("windows") ? ".exe" : "";

const cargoArgs = ["build", "--release", "--locked", "-p", "termquorum-daemon", "-p", "termquorum-cli"];
if (explicitTarget) cargoArgs.push("--target", explicitTarget);
console.log(`cargo ${cargoArgs.join(" ")}`);
execFileSync("cargo", cargoArgs, { cwd: root, stdio: "inherit" });

const built = explicitTarget ? join(root, "target", explicitTarget, "release") : join(root, "target", "release");
const outDir = join(root, "apps", "desktop", "src-tauri", "binaries");
mkdirSync(outDir, { recursive: true });

for (const name of ["termquorumd", "termquorum"]) {
  const from = join(built, `${name}${exe}`);
  const to = join(outDir, `${name}-${triple}${exe}`);
  copyFileSync(from, to);
  if (!exe) chmodSync(to, 0o755);
  console.log(`${from} -> ${to}`);
}
