/**
 * `fast-check` canonicality properties for the CBOR and COSE_Sign1 decoders: any
 * accepted input is the unique encoding of its value, so it re-encodes identically.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { hexEncodeLower } from "../../src/proof/bytes.ts";
import {
  cborArray,
  cborBytes,
  cborInt,
  cborMap,
  cborTag,
  cborText,
  decodeCbor,
  encodeCbor,
  type CborValue,
} from "../../src/proof/cbor.ts";
import {
  COSE_ALG_ML_DSA_65,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  COSE_HDR_TYP,
  COSE_TAG_SIGN1,
  parseCoseSign1,
} from "../../src/proof/cose.ts";

const textArb = fc.string({ maxLength: 40, unit: "binary" });
const mapKeyArb = fc.oneof(fc.maxSafeInteger().map(cborInt), textArb.map(cborText));

function mapArb(valueArb: fc.Arbitrary<CborValue>): fc.Arbitrary<CborValue> {
  return fc
    .uniqueArray(fc.tuple(mapKeyArb, valueArb), {
      maxLength: 5,
      selector: ([key]) => hexEncodeLower(encodeCbor(key)),
    })
    .map(cborMap);
}

const cborValueArb = fc.letrec<{ value: CborValue }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 4, depthSize: "medium" },
    fc.oneof(
      fc.maxSafeInteger().map(cborInt),
      fc.integer({ min: -300, max: 300 }).map(cborInt),
      fc.uint8Array({ maxLength: 40 }).map(cborBytes),
      textArb.map(cborText),
      fc.boolean().map((value): CborValue => ({ kind: "bool", value })),
      fc.constant<CborValue>({ kind: "null" }),
    ),
    fc.array(tie("value"), { maxLength: 5 }).map(cborArray),
    mapArb(tie("value")),
    tie("value").map((inner) => cborTag(COSE_TAG_SIGN1, inner)),
  ),
})).value;

interface ByteEdit {
  readonly at: number;
  readonly byte: number;
  readonly op: "replace" | "insert" | "delete";
}

const editsArb: fc.Arbitrary<readonly ByteEdit[]> = fc.array(
  fc.record({
    at: fc.nat(),
    byte: fc.integer({ min: 0, max: 255 }),
    op: fc.constantFrom("replace", "insert", "delete"),
  }),
  { minLength: 1, maxLength: 3 },
);

function applyEdits(bytes: Uint8Array, edits: readonly ByteEdit[]): Uint8Array {
  const out = [...bytes];
  for (const { at, byte, op } of edits) {
    const index = at % (out.length + 1);
    out.splice(index, op === "insert" ? 0 : 1, ...(op === "delete" ? [] : [byte]));
  }
  return Uint8Array.from(out);
}

const coseArb = fc
  .record({
    kid: fc.option(fc.uint8Array({ minLength: 32, maxLength: 32 }), { nil: undefined }),
    typ: fc.option(textArb, { nil: undefined }),
    contentType: fc.option(textArb, { nil: undefined }),
    // Labels >= 100 cannot overlap the protected labels.
    unprotected: fc.uniqueArray(fc.integer({ min: 100, max: 100_000 }), { maxLength: 3 }),
    payload: fc.uint8Array({ maxLength: 80 }),
    signature: fc.uint8Array({ maxLength: 80 }),
  })
  .map((input) => {
    const kid = input.kid === undefined ? undefined : Uint8Array.of(0x12, 0x20, ...input.kid);
    const entries: (readonly [CborValue, CborValue])[] = [
      [cborInt(COSE_HDR_ALG), cborInt(COSE_ALG_ML_DSA_65)],
    ];
    if (kid !== undefined) entries.push([cborInt(COSE_HDR_KID), cborBytes(kid)]);
    if (input.typ !== undefined) entries.push([cborInt(COSE_HDR_TYP), cborText(input.typ)]);
    if (input.contentType !== undefined) {
      entries.push([cborInt(COSE_HDR_CONTENT_TYPE), cborText(input.contentType)]);
    }
    const protectedRaw = encodeCbor(cborMap(entries));
    const bytes = encodeCbor(
      cborTag(
        COSE_TAG_SIGN1,
        cborArray([
          cborBytes(protectedRaw),
          cborMap(input.unprotected.map((label) => [cborInt(label), cborBytes(input.payload)])),
          cborBytes(input.payload),
          cborBytes(input.signature),
        ]),
      ),
    );
    return { ...input, kid, protectedRaw, bytes };
  });

function expectCanonicalCbor(bytes: Uint8Array): void {
  const strict = decodeCbor(bytes);
  if (strict.ok) {
    expect(encodeCbor(strict.value)).toEqual(bytes);
  }
  const serdeOrder = decodeCbor(bytes, { canonicalMapKeys: false });
  if (serdeOrder.ok) {
    expect(encodeCbor(serdeOrder.value, { preserveMapOrder: true })).toEqual(bytes);
  } else {
    // Relaxing key order can only widen what is accepted.
    expect(strict.ok).toBe(false);
  }
}

/** Rebuild a COSE_Sign1 from the parser's output plus the (unreturned) unprotected map. */
function expectCanonicalCose(bytes: Uint8Array): void {
  const parsed = parseCoseSign1(bytes);
  if (!parsed.ok) return;
  const outer = decodeCbor(bytes);
  if (!outer.ok || outer.value.kind !== "tag" || outer.value.inner.kind !== "array") {
    throw new Error("parseCoseSign1 accepted bytes that are not a tagged CBOR array");
  }
  const unprotected = outer.value.inner.value[1];
  if (unprotected === undefined) throw new Error("missing unprotected header map");
  const { protectedRaw, payload, signature } = parsed.value;
  expect(
    encodeCbor(
      cborTag(
        COSE_TAG_SIGN1,
        cborArray([cborBytes(protectedRaw), unprotected, cborBytes(payload), cborBytes(signature)]),
      ),
    ),
  ).toEqual(bytes);
  const header = decodeCbor(protectedRaw);
  expect(header.ok && encodeCbor(header.value)).toEqual(protectedRaw);
}

describe("CBOR and COSE_Sign1 decoder properties", () => {
  it("every encoded CBOR value decodes and re-encodes to the same bytes", () => {
    fc.assert(
      fc.property(cborValueArb, (value) => {
        const bytes = encodeCbor(value);
        const decoded = decodeCbor(bytes);
        if (!decoded.ok) throw new Error(`${decoded.error.code}: ${decoded.error.message}`);
        expect(encodeCbor(decoded.value)).toEqual(bytes);
      }),
      { numRuns: 1_000 },
    );
  });

  it("mutated or arbitrary CBOR never throws, and anything accepted re-encodes identically", () => {
    fc.assert(
      fc.property(cborValueArb, editsArb, fc.uint8Array({ maxLength: 24 }), (value, edits, noise) => {
        expectCanonicalCbor(applyEdits(encodeCbor(value), edits));
        expectCanonicalCbor(noise);
      }),
      { numRuns: 3_000 },
    );
  });

  it("every well-formed COSE_Sign1 parses to its exact parts and re-encodes identically", () => {
    fc.assert(
      fc.property(coseArb, (cose) => {
        const parsed = parseCoseSign1(cose.bytes);
        if (!parsed.ok) throw new Error(`${parsed.error.code}: ${parsed.error.message}`);
        expect(parsed.value).toEqual({
          protectedRaw: cose.protectedRaw,
          protectedHeader: {
            alg: COSE_ALG_ML_DSA_65,
            kid: cose.kid,
            typ: cose.typ,
            contentType: cose.contentType,
          },
          payload: cose.payload,
          signature: cose.signature,
        });
        expectCanonicalCose(cose.bytes);
      }),
      { numRuns: 500 },
    );
  });

  it("mutated COSE_Sign1 never throws, and anything accepted re-encodes identically", () => {
    fc.assert(
      fc.property(coseArb, editsArb, (cose, edits) => {
        expectCanonicalCose(applyEdits(cose.bytes, edits));
      }),
      { numRuns: 2_000 },
    );
  });
});
