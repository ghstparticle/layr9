/**
 * Supply-chain boundary regression tests (INV-1 / F5):
 * - `@noble/post-quantum` must never appear in runtime `dependencies`,
 *   `optionalDependencies`, or `peerDependencies` in `package.json`.
 * - While retained in `devDependencies` as a test-only interop oracle and
 *   offline bootstrap helper, `@noble/post-quantum` must remain exact-pinned
 *   (no `^`, `~`, or floating range).
 * - Production source under `src/**` must have zero imports or references to
 *   `@noble/post-quantum` (or sibling `@noble/*` packages).
 */

import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = process.cwd();
const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+$/;

function readJsonRecord(filePath: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(readFileSync(filePath, "utf8"));
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Expected JSON object at ${filePath}`);
  }
  return Object.fromEntries(Object.entries(parsed));
}

function asStringMap(val: unknown): Record<string, string> {
  if (typeof val !== "object" || val === null || Array.isArray(val)) {
    return {};
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(val)) {
    if (typeof v === "string") {
      out[k] = v;
    }
  }
  return out;
}

function collectFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

describe("supply-chain boundary for @noble/post-quantum (INV-1 / F5)", () => {
  const pkg = readJsonRecord(join(ROOT, "package.json"));

  it("package.json has zero @noble/* packages in runtime dependencies", () => {
    for (const field of ["dependencies", "optionalDependencies", "peerDependencies"] as const) {
      const deps = asStringMap(pkg[field]);
      for (const depName of Object.keys(deps)) {
        expect(depName, `${field} must not contain ${depName}`).not.toMatch(/^@noble\//);
      }
    }
    expect(pkg["dependencies"]).toBeUndefined();
  });

  it("keeps @noble/post-quantum strictly exact-pinned in devDependencies", () => {
    const devDeps = asStringMap(pkg["devDependencies"]);
    const version = devDeps["@noble/post-quantum"];
    expect(version).toBeDefined();
    if (version !== undefined) {
      expect(version).toMatch(EXACT_SEMVER_RE);
    }
  });

  it("src/** contains zero imports or references to @noble/post-quantum or sibling @noble/* packages", () => {
    const srcFiles = collectFiles(join(ROOT, "src"));
    expect(srcFiles.length).toBeGreaterThan(0);

    const violations: string[] = [];
    for (const filePath of srcFiles) {
      const content = readFileSync(filePath, "utf8");
      if (/@noble\/(post-quantum|curves|hashes|ciphers)\b/.test(content)) {
        violations.push(relative(ROOT, filePath));
      }
    }
    expect(violations).toEqual([]);
  });

  it("CI static gates (.dependency-cruiser.cjs and scripts/check-forbidden.sh) enforce no-noble-in-src", () => {
    const depcruise = readFileSync(join(ROOT, ".dependency-cruiser.cjs"), "utf8");
    expect(depcruise).toContain("no-noble-in-src");
    expect(depcruise).toContain("@noble/post-quantum");

    const forbidden = readFileSync(join(ROOT, "scripts", "check-forbidden.sh"), "utf8");
    expect(forbidden).toContain("@noble/post-quantum");
  });
});
