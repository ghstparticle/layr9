/**
 * `fast-check` properties for the strict JSON parser, RFC 8785 JCS canonicalizer, and
 * did:webvh log verifier.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  canonicalizeJcs,
  generateWebvhUpdateKey,
  MAX_JSON_DEPTH,
  parseJsonNoDuplicateKeys,
  verifyDidWebvhLog,
  type JsonValue,
} from "../../src/proof/webvh.ts";
import { appendWebvhEntry, buildWebvhIdentity } from "./helpers.ts";

const jsonTextArb = fc
  .tuple(
    fc.jsonValue({ maxDepth: 5, stringUnit: "binary" }),
    fc.constantFrom(undefined, 1, "\t"),
  )
  .map(([value, indent]) => JSON.stringify(value, null, indent));

/** Near-JSON: token soup plus single-character edits of valid documents. */
const nearJsonArb = fc.oneof(
  fc
    .array(
      fc.constantFrom(
        "{", "}", "[", "]", ",", ":", '"', "\\", " ", "\n", "\u00a0", "\ufeff",
        '"a"', '"b"', '"__proto__"', '"\\u0061"', '"\\ud800"', '"\\x"',
        "true", "false", "null", "0", "-0", "01", "1.", ".5", "1e400", "-1.5E+3", "+1", "NaN",
      ),
      { maxLength: 14 },
    )
    .map((tokens) => tokens.join("")),
  fc
    .tuple(jsonTextArb, fc.nat(), fc.constantFrom("", '"', ",", "\\", "0", "}", "\u0000"))
    .map(([text, pick, char]) => {
      const at = pick % text.length;
      return text.slice(0, at) + char + text.slice(at + 1);
    }),
);

function expectJsonParseParity(text: string): void {
  const strict = parseJsonNoDuplicateKeys(text);
  let native: { readonly value: unknown } | undefined;
  try {
    native = { value: JSON.parse(text) };
  } catch {
    native = undefined;
  }
  if (strict.ok) {
    expect(native).toStrictEqual({ value: strict.value });
  } else if (native !== undefined) {
    // The only valid JSON the strict parser may refuse: duplicate keys, overflow, and deep nesting.
    expect(strict.error.message).toMatch(/duplicate JSON object key|non-finite JSON number|max depth/);
  }
}

function mustParse(text: string): JsonValue {
  const res = parseJsonNoDuplicateKeys(text);
  if (!res.ok) throw new Error(`${res.error.code}: ${res.error.message}`);
  return res.value;
}

describe("strict JSON, JCS, and did:webvh properties", () => {
  it("parseJsonNoDuplicateKeys accepts valid JSON and agrees with JSON.parse", () => {
    fc.assert(
      fc.property(jsonTextArb, (text) => {
        expect(mustParse(text)).toStrictEqual(JSON.parse(text));
      }),
      { numRuns: 500 },
    );
    fc.assert(fc.property(nearJsonArb, expectJsonParseParity), { numRuns: 3_000 });
  });

  it("parseJsonNoDuplicateKeys rejects a repeated key at any depth, however it is escaped", () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 1, maxLength: 8 }),
        fc.nat({ max: MAX_JSON_DEPTH - 2 }),
        (key, depth) => {
          const escaped = Array.from(key)
            .map((ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`)
            .join("");
          const inner = `{${JSON.stringify(key)}:1,"${escaped}":2}`;
          const res = parseJsonNoDuplicateKeys("[".repeat(depth) + inner + "]".repeat(depth));
          expect(res.ok ? "accepted" : res.error.code).toBe("DUPLICATE_JSON_KEY");
        },
      ),
      { numRuns: 300 },
    );
  });

  it("canonicalizeJcs is idempotent, preserves the value, and ignores key order", () => {
    fc.assert(
      fc.property(jsonTextArb, (text) => {
        const value = mustParse(text);
        const canonical = canonicalizeJcs(value);
        const reparsed = mustParse(canonical);
        expect(canonicalizeJcs(reparsed)).toBe(canonical);
        // JCS writes -0 as 0, so compare against a value with the same normalization.
        expect(reparsed).toStrictEqual(JSON.parse(JSON.stringify(value)));
      }),
      { numRuns: 500 },
    );
    fc.assert(
      fc.property(
        fc.uniqueArray(fc.string({ maxLength: 6, unit: "binary" }), { maxLength: 8 }),
        (keys) => {
          const objectText = (order: readonly string[]): string =>
            `{${order.map((key) => `${JSON.stringify(key)}:${JSON.stringify(key)}`).join(",")}}`;
          expect(canonicalizeJcs(mustParse(objectText(keys)))).toBe(
            canonicalizeJcs(mustParse(objectText(keys.toReversed()))),
          );
        },
      ),
      { numRuns: 300 },
    );
  });

  it("any single-character substitution or deletion in a valid did:webvh log is rejected", async () => {
    const now = 1_796_740_800; // 2026-12-08T16:00:00Z
    const id = await buildWebvhIdentity("directory.layr0.dev:agents:mutation");
    const nextKey = await generateWebvhUpdateKey();
    if (!nextKey.ok) throw new Error(nextKey.error.message);
    const entry2 = await appendWebvhEntry(
      id.latestVersionId,
      1,
      id.did,
      id.mldsaKeyPair.rawPublicKey,
      id.nextUpdateKey2,
      nextKey.value,
      "2026-12-08T13:00:00Z",
    );
    const lines = [id.didJsonl.trimEnd(), entry2.line];
    const baseline = await verifyDidWebvhLog(id.did, lines.join("\n"), now);
    expect(baseline.ok).toBe(true);

    // Public keys dominate the log, so also aim directly at the JSON around them.
    const structural = lines.flatMap((line, entry) =>
      [...line.matchAll(/[{}[\]:,"]/g)].map((match) => ({ entry, at: match.index })),
    );
    const targetArb = fc.oneof(
      fc.record({ entry: fc.nat({ max: 1 }), at: fc.nat() }),
      fc.constantFrom(...structural),
    );
    const replacementArb = fc.oneof(
      fc.constant(""),
      fc.constantFrom(" ", '"', "\\", ",", "0", "1", "A", "z", "\u0000"),
      fc.string({ minLength: 1, maxLength: 1 }),
    );

    await fc.assert(
      fc.asyncProperty(targetArb, replacementArb, async ({ entry, at }, replacement) => {
        const line = lines[entry] ?? "";
        const index = at % line.length;
        fc.pre(line[index] !== replacement);
        const mutated = line.slice(0, index) + replacement + line.slice(index + 1);
        const log = lines.map((original, i) => (i === entry ? mutated : original)).join("\n");
        expect((await verifyDidWebvhLog(id.did, log, now)).ok).toBe(false);
      }),
      { numRuns: 300 },
    );
  }, 30_000);
});
