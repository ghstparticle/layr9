/**
 * `fast-check` properties for the RFC 9421 `Signature-Input` and `Signature` parsers.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  base64StandardEncode,
  parseSignatureHeader,
  parseSignatureInputHeader,
} from "../../src/core/httpsig.ts";

/** RFC 8941 string whose content can imitate the surrounding dictionary syntax. */
const sfStringArb = fc
  .array(
    fc.oneof(
      fc.constantFrom('"', "\\", "(", ")", ";", ",", " ", 'sig2=("@method")', ";alg=", "sig2=:"),
      fc.string({ maxLength: 6 }),
    ),
    { maxLength: 5 },
  )
  .map((parts) => `"${parts.join("").replace(/["\\]/g, "\\$&")}"`);

const componentsArb = fc.shuffledSubarray(
  ["@method", "@target-uri", "content-digest", "layr0-did", "layr0-session", "x-a)b", "x-a;b"],
  { minLength: 0 },
);

const paramsArb = fc
  .tuple(
    fc.shuffledSubarray(["created", "expires", "nonce", "alg", "keyid", "tag", "x.flag"]),
    fc.array(
      fc.oneof(
        sfStringArb.map((value) => `=${value}`),
        fc.integer({ min: -1_000, max: 2_000_000_000 }).map((value) => `=${value}`),
        fc.constantFrom("=token/1", "=?1", "=:AAAA:", ""),
      ),
      { minLength: 7, maxLength: 7 },
    ),
    fc.constantFrom("", " "),
  )
  .map(([keys, values, gap]) => keys.map((key, i) => `;${gap}${key}${values[i] ?? ""}`).join(""));

const memberArb = fc
  .tuple(componentsArb, fc.constantFrom(" ", "  "), fc.constantFrom("", " "), paramsArb)
  .map(([components, gap, pad, params]) => ({
    components,
    text: `(${pad}${components.map((name) => `"${name}"`).join(gap)}${pad})${params}`,
  }));

const separatorArb = fc.constantFrom(",", ", ", " ,", "\t,\t ");
const owsArb = fc.constantFrom("", " ", "\t ");
/** None of these can extend a complete parameter list or byte sequence. */
const junkArb = fc.constantFrom(",", ", ", ")", " x", '"', ";", ";=", " ;a", "\r\n", "\u0000", ",sig2");

describe("RFC 9421 signature header parser properties", () => {
  it("verbatimParams is the exact signed substring for every member", () => {
    fc.assert(
      fc.property(
        fc.uniqueArray(fc.constantFrom("sig1", "sig2", "sig3"), { minLength: 1 }),
        fc.array(memberArb, { minLength: 3, maxLength: 3 }),
        separatorArb,
        owsArb,
        junkArb,
        (labels, bodies, separator, ows, junk) => {
          const members = labels.map((label, i) => ({
            label,
            ...(bodies[i] ?? { components: [], text: "()" }),
          }));
          const list = members.map(({ label, text }) => `${label}=${text}`).join(separator);
          const parsed = parseSignatureInputHeader(`${ows}${list}${ows}`);
          if (!parsed.ok) throw new Error(`${parsed.error.code}: ${parsed.error.message}`);
          expect([...parsed.value.keys()]).toEqual(labels);
          for (const { label, components, text } of members) {
            expect(parsed.value.get(label)?.verbatimParams).toBe(text);
            expect(parsed.value.get(label)?.components).toEqual(components);
          }

          expect(parseSignatureInputHeader(`${list}${junk}`).ok).toBe(false);
          expect(parseSignatureInputHeader(`${list},${labels[0] ?? ""}=()`).ok).toBe(false);
        },
      ),
      { numRuns: 1_000 },
    );
  });

  it("parseSignatureHeader returns each member's exact bytes and rejects trailing junk", () => {
    fc.assert(
      fc.property(
        fc.uniqueArray(fc.constantFrom("sig1", "sig2", "sig3"), { minLength: 1 }),
        fc.array(fc.uint8Array({ maxLength: 80 }), { minLength: 3, maxLength: 3 }),
        separatorArb,
        junkArb,
        (labels, values, separator, junk) => {
          const members = labels.map((label, i) => ({ label, bytes: values[i] ?? new Uint8Array() }));
          const header = members
            .map(({ label, bytes }) => `${label}=:${base64StandardEncode(bytes)}:`)
            .join(separator);
          const parsed = parseSignatureHeader(header);
          if (!parsed.ok) throw new Error(`${parsed.error.code}: ${parsed.error.message}`);
          expect([...parsed.value]).toEqual(members.map(({ label, bytes }) => [label, bytes]));
          expect(parseSignatureHeader(`${header}${junk}`).ok).toBe(false);
          expect(parseSignatureHeader(`${header},${labels[0] ?? ""}=:AAAA:`).ok).toBe(false);
        },
      ),
      { numRuns: 500 },
    );
  });

  it("neither parser throws on arbitrary header text", () => {
    const soupArb = fc
      .array(
        fc.oneof(
          fc.constantFrom("sig2", "=", "(", ")", ";", ",", '"', "\\", ":", "?1", "-", "1", " ", "a"),
          fc.string({ maxLength: 4, unit: "binary" }),
        ),
        { maxLength: 20 },
      )
      .map((parts) => parts.join(""));
    fc.assert(
      fc.property(soupArb, (text) => {
        expect(() => parseSignatureInputHeader(text)).not.toThrow();
        expect(() => parseSignatureHeader(text)).not.toThrow();
      }),
      { numRuns: 1_000 },
    );
  });
});
