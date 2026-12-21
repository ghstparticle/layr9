/**
 * FIPS 204 Algorithm 8 (ML-DSA.Verify_internal) & Algorithm 21 (HintBitUnpack)
 * structural negative-vector suite exercised directly against `src/proof/mldsa.ts`
 * running on real Cloudflare `workerd` native WebCrypto `ML-DSA-65`.
 *
 * NIST ACVP test suites omit several mandatory structural verification checks
 * (notably CVE-2026-24850: duplicate/non-strictly-increasing hint indices in
 * `HintBitUnpack`). Each test below mutates a single structural invariant of a
 * real native-WebCrypto ML-DSA-65 signature while asserting all other invariants
 * remain valid, proving `workerd` + `src/proof/mldsa.ts` rejects every invalid
 * encoding and boundary violation.
 */

import { beforeAll, describe, expect, it } from "vitest";
import { concatBytes, constantTimeEqual, utf8Encode } from "../../src/proof/bytes.ts";
import {
  importMlDsa65KeyPairFromSeed,
  MLDSA65_PK_RAW_BYTES,
  MLDSA65_SIG_BYTES,
  signMlDsa65,
  verifyMlDsa65Key,
  verifyMlDsa65Raw,
  type MlDsaError,
} from "../../src/proof/mldsa.ts";
import type { Result } from "../../src/shared/result.ts";

// Exact FIPS 204 ML-DSA-65 wire layout (3,309 B sig, 1,952 B pk):
// λ = 192, k = 6, l = 5, γ₁ = 2^19 = 524288, β = 196, ω = 55.
const CTILDE_OFFSET = 0;
const CTILDE_BYTES = 48;

const Z_OFFSET = 48;
const Z_POLYS = 5;
const Z_COEFFS_PER_POLY = 256;
const Z_BYTES_PER_POLY = 640;
const Z_TOTAL_BYTES = Z_POLYS * Z_BYTES_PER_POLY; // 3200 B

const GAMMA1 = 1 << 19; // 524288
const BETA = 196;
// BitPack encodes v = γ₁ - coeff ∈ [0, 2^20 - 1].
// Valid |coeff| < γ₁ - β iff v ∈ [β + 1, 2*γ₁ - β - 1] = [197, 1048379].
const Z_ENCODED_MIN_VALID = BETA + 1; // 197 => coeff = +(γ₁ - β - 1)
const Z_ENCODED_MAX_VALID = 2 * GAMMA1 - BETA - 1; // 1048379 => coeff = -(γ₁ - β - 1)
const Z_ENCODED_BOUNDARY_POS = BETA; // 196 => coeff = +(γ₁ - β) [invalid]
const Z_ENCODED_BOUNDARY_NEG = 2 * GAMMA1 - BETA; // 1048380 => coeff = -(γ₁ - β) [invalid]
const Z_ENCODED_PLUS_GAMMA1 = 0; // 0 => coeff = +γ₁ [invalid]

const HINT_OFFSET = 3248;
const HINT_OMEGA = 55;
const HINT_K = 6;
const HINT_BYTES = HINT_OMEGA + HINT_K; // 61 B
const HINT_ENDS_OFFSET = HINT_OFFSET + HINT_OMEGA; // 3303

interface ValidFixture {
  readonly publicKey: CryptoKey;
  readonly rawPublicKey: Uint8Array;
  readonly wrongRawPublicKey: Uint8Array;
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
  readonly multiHintPoly: number;
  readonly monotonicPoly: number;
  readonly totalHints: number;
}

function byteAt(buf: Uint8Array, idx: number): number {
  const val = buf[idx];
  if (val === undefined) {
    throw new RangeError(`Byte index ${idx} out of bounds for length ${buf.byteLength}`);
  }
  return val;
}

/**
 * Unpack a single 20-bit little-endian encoded `z` coefficient `v = γ₁ - coeff`.
 * Every consecutive pair `(2m, 2m + 1)` occupies 5 bytes (40 bits).
 */
function getZEncodedCoeff(sig: Uint8Array, poly: number, coeff: number): number {
  const pair = coeff >>> 1;
  const base = Z_OFFSET + poly * Z_BYTES_PER_POLY + pair * 5;
  if (coeff % 2 === 0) {
    return byteAt(sig, base) | (byteAt(sig, base + 1) << 8) | ((byteAt(sig, base + 2) & 0x0f) << 16);
  }
  return (byteAt(sig, base + 2) >>> 4) | (byteAt(sig, base + 3) << 4) | (byteAt(sig, base + 4) << 12);
}

/**
 * Pack a single 20-bit little-endian encoded `z` coefficient `v ∈ [0, 2^20 - 1]`.
 */
function setZEncodedCoeff(sig: Uint8Array, poly: number, coeff: number, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xfffff) {
    throw new RangeError(`20-bit z coefficient out of range: ${value}`);
  }
  const pair = coeff >>> 1;
  const base = Z_OFFSET + poly * Z_BYTES_PER_POLY + pair * 5;
  if (coeff % 2 === 0) {
    sig[base] = value & 0xff;
    sig[base + 1] = (value >>> 8) & 0xff;
    sig[base + 2] = (byteAt(sig, base + 2) & 0xf0) | ((value >>> 16) & 0x0f);
  } else {
    sig[base + 2] = (byteAt(sig, base + 2) & 0x0f) | ((value & 0x0f) << 4);
    sig[base + 3] = (value >>> 4) & 0xff;
    sig[base + 4] = (value >>> 12) & 0xff;
  }
}

function getHintEnds(sig: Uint8Array): number[] {
  const ends: number[] = [];
  for (let i = 0; i < HINT_K; i += 1) {
    ends.push(byteAt(sig, HINT_ENDS_OFFSET + i));
  }
  return ends;
}

function getPolyHintBounds(ends: readonly number[], poly: number): { start: number; end: number } {
  const start = poly === 0 ? 0 : (ends[poly - 1] ?? 0);
  const end = ends[poly] ?? 0;
  return { start, end };
}

function expectRejected(res: Result<boolean, MlDsaError>): void {
  if (res.ok) {
    expect(res.value).toBe(false);
  } else {
    expect(res.error.code).toBe("CRYPTO_ERROR");
  }
}

async function assertSignatureRejected(
  fx: ValidFixture,
  mutatedSig: Uint8Array,
): Promise<void> {
  const rawRes = await verifyMlDsa65Raw(fx.rawPublicKey, fx.message, mutatedSig);
  expectRejected(rawRes);
  const keyRes = await verifyMlDsa65Key(fx.publicKey, fx.message, mutatedSig);
  expectRejected(keyRes);
}

function hasValidHintStructure(sig: Uint8Array): boolean {
  const ends = getHintEnds(sig);
  let prevEnd = 0;
  for (let p = 0; p < HINT_K; p += 1) {
    const end = ends[p];
    if (end === undefined || end < prevEnd || end > HINT_OMEGA) {
      return false;
    }
    for (let j = prevEnd + 1; j < end; j += 1) {
      if (byteAt(sig, HINT_OFFSET + j - 1) >= byteAt(sig, HINT_OFFSET + j)) {
        return false;
      }
    }
    prevEnd = end;
  }
  for (let j = prevEnd; j < HINT_OMEGA; j += 1) {
    if (byteAt(sig, HINT_OFFSET + j) !== 0) {
      return false;
    }
  }
  return true;
}

describe("FIPS 204 Algorithm 8 / Algorithm 21 ML-DSA-65 structural negative vectors (native workerd)", () => {
  let fx: ValidFixture;

  beforeAll(async () => {
    expect(CTILDE_BYTES + Z_TOTAL_BYTES + HINT_BYTES).toBe(MLDSA65_SIG_BYTES);

    const seed = new Uint8Array(32);
    const wrongSeed = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      seed[i] = (i * 11 + 3) & 0xff;
      wrongSeed[i] = (i * 17 + 29) & 0xff;
    }

    const kpRes = await importMlDsa65KeyPairFromSeed(seed);
    expect(kpRes.ok).toBe(true);
    if (!kpRes.ok) {
      throw new Error(`Failed to import deterministic ML-DSA-65 keypair: ${kpRes.error.message}`);
    }

    const wrongKpRes = await importMlDsa65KeyPairFromSeed(wrongSeed);
    expect(wrongKpRes.ok).toBe(true);
    if (!wrongKpRes.ok) {
      throw new Error(`Failed to import secondary ML-DSA-65 keypair: ${wrongKpRes.error.message}`);
    }

    const baseMessage = "fips204-mldsa65-structural-negative-vector-message-v1";
    let chosen: ValidFixture | undefined;

    for (let attempt = 0; attempt < 64; attempt += 1) {
      const message = utf8Encode(`${baseMessage}#${attempt}`);
      const sigRes = await signMlDsa65(kpRes.value.privateKey, message);
      expect(sigRes.ok).toBe(true);
      if (!sigRes.ok) {
        continue;
      }
      const sig = sigRes.value;
      if (!hasValidHintStructure(sig)) {
        continue;
      }
      const ends = getHintEnds(sig);
      const totalHints = ends[HINT_K - 1] ?? HINT_OMEGA;
      // Require at least two distinct unused hint slots (end[5] and 54).
      if (totalHints > HINT_OMEGA - 2) {
        continue;
      }
      let multiHintPoly = -1;
      for (let p = 0; p < HINT_K; p += 1) {
        const { start, end } = getPolyHintBounds(ends, p);
        if (end - start >= 2) {
          multiHintPoly = p;
          break;
        }
      }
      // Pick i in [1, 4] with end[i-1] >= 1 so decreasing end[i] to end[i-1]-1
      // violates only monotonicity while leaving end[5] and trailing zeros intact.
      let monotonicPoly = -1;
      for (let p = 1; p < HINT_K - 1; p += 1) {
        const prevEnd = ends[p - 1] ?? 0;
        if (prevEnd >= 1) {
          monotonicPoly = p;
          break;
        }
      }
      if (multiHintPoly === -1 || monotonicPoly === -1) {
        continue;
      }
      chosen = {
        publicKey: kpRes.value.publicKey,
        rawPublicKey: kpRes.value.rawPublicKey,
        wrongRawPublicKey: wrongKpRes.value.rawPublicKey,
        message,
        signature: sig,
        multiHintPoly,
        monotonicPoly,
        totalHints,
      };
      break;
    }

    if (chosen === undefined) {
      throw new Error("Could not obtain a valid ML-DSA-65 signature satisfying structural preconditions");
    }
    fx = chosen;
  });

  it("1. control (positive): verifies unmutated native ML-DSA-65 signature and asserts structural preconditions", async () => {
    expect(fx.rawPublicKey.byteLength).toBe(MLDSA65_PK_RAW_BYTES);
    expect(fx.signature.byteLength).toBe(MLDSA65_SIG_BYTES);
    expect(fx.totalHints).toBeLessThan(HINT_OMEGA);
    expect(fx.totalHints).toBeLessThanOrEqual(HINT_OMEGA - 2);
    expect(hasValidHintStructure(fx.signature)).toBe(true);

    const ends = getHintEnds(fx.signature);
    const { start, end } = getPolyHintBounds(ends, fx.multiHintPoly);
    expect(end - start).toBeGreaterThanOrEqual(2);

    // Confirm every 20-bit z coefficient is strictly within [197, 1048379]
    // and that our 20-bit unpack/pack codec round-trips bit-identically.
    const roundTripped = new Uint8Array(fx.signature);
    for (let p = 0; p < Z_POLYS; p += 1) {
      for (let c = 0; c < Z_COEFFS_PER_POLY; c += 1) {
        const v = getZEncodedCoeff(fx.signature, p, c);
        expect(v).toBeGreaterThanOrEqual(Z_ENCODED_MIN_VALID);
        expect(v).toBeLessThanOrEqual(Z_ENCODED_MAX_VALID);
        setZEncodedCoeff(roundTripped, p, c, v);
      }
    }
    expect(constantTimeEqual(roundTripped, fx.signature)).toBe(true);

    expect(await verifyMlDsa65Raw(fx.rawPublicKey, fx.message, fx.signature)).toEqual({
      ok: true,
      value: true,
    });
    expect(await verifyMlDsa65Key(fx.publicKey, fx.message, fx.signature)).toEqual({
      ok: true,
      value: true,
    });
  });

  it("2. CVE-2026-24850: rejects duplicate hint index (h[j] == h[j-1]) inside a polynomial", async () => {
    const ends = getHintEnds(fx.signature);
    const { start, end } = getPolyHintBounds(ends, fx.multiHintPoly);
    expect(end - start).toBeGreaterThanOrEqual(2);

    // 2a. True CVE-2026-24850 malleability vector: INSERT a duplicate of h[start]
    // at start + 1, shift subsequent hint indices right by 1, and increment
    // end[multiHintPoly..5] by 1 (possible since totalHints < 55).
    // The unpacked hint bit-matrix h is 100% IDENTICAL to the valid signature,
    // so an implementation that uses `<=` instead of strict `<` in HintBitUnpack
    // would falsely accept it; only strict `<` catches this!
    const insertedDup = new Uint8Array(fx.signature);
    for (let j = fx.totalHints; j > start + 1; j -= 1) {
      insertedDup[HINT_OFFSET + j] = byteAt(fx.signature, HINT_OFFSET + j - 1);
    }
    insertedDup[HINT_OFFSET + start + 1] = byteAt(fx.signature, HINT_OFFSET + start);
    for (let p = fx.multiHintPoly; p < HINT_K; p += 1) {
      const origEnd = ends[p];
      expect(origEnd).toBeDefined();
      if (origEnd === undefined) return;
      insertedDup[HINT_ENDS_OFFSET + p] = origEnd + 1;
    }
    const insertedEnds = getHintEnds(insertedDup);
    expect(insertedEnds[HINT_K - 1]).toBe(fx.totalHints + 1);
    expect(insertedEnds[HINT_K - 1]).toBeLessThanOrEqual(HINT_OMEGA);
    expect(byteAt(insertedDup, HINT_OFFSET + start + 1)).toBe(
      byteAt(insertedDup, HINT_OFFSET + start),
    );
    for (let j = fx.totalHints + 1; j < HINT_OMEGA; j += 1) {
      expect(byteAt(insertedDup, HINT_OFFSET + j)).toBe(0);
    }
    expect(hasValidHintStructure(insertedDup)).toBe(false);

    await assertSignatureRejected(fx, insertedDup);

    // 2b. In-place overwrite h[start + 1] = h[start]: non-strictly monotonic (<=)
    // while keeping ends, trailing zeros, and all other pairs strictly valid.
    const dupLower = new Uint8Array(fx.signature);
    dupLower[HINT_OFFSET + start + 1] = byteAt(dupLower, HINT_OFFSET + start);

    expect(byteAt(dupLower, HINT_OFFSET + start + 1)).toBe(byteAt(dupLower, HINT_OFFSET + start));
    expect(getHintEnds(dupLower)).toEqual(ends);
    for (let j = fx.totalHints; j < HINT_OMEGA; j += 1) {
      expect(byteAt(dupLower, HINT_OFFSET + j)).toBe(0);
    }
    if (end - start >= 3) {
      expect(byteAt(dupLower, HINT_OFFSET + start + 1)).toBeLessThan(
        byteAt(dupLower, HINT_OFFSET + start + 2),
      );
    }
    expect(hasValidHintStructure(dupLower)).toBe(false);

    await assertSignatureRejected(fx, dupLower);

    // 2c. In-place duplicate at the upper index of the final pair in the polynomial.
    const dupUpper = new Uint8Array(fx.signature);
    dupUpper[HINT_OFFSET + end - 2] = byteAt(dupUpper, HINT_OFFSET + end - 1);
    expect(byteAt(dupUpper, HINT_OFFSET + end - 2)).toBe(byteAt(dupUpper, HINT_OFFSET + end - 1));
    expect(hasValidHintStructure(dupUpper)).toBe(false);

    await assertSignatureRejected(fx, dupUpper);
  });

  it("3. rejects unsorted / decreasing hint index (h[j] < h[j-1]) within a polynomial", async () => {
    const ends = getHintEnds(fx.signature);
    const { start, end } = getPolyHintBounds(ends, fx.multiHintPoly);
    expect(end - start).toBeGreaterThanOrEqual(2);

    const swapped = new Uint8Array(fx.signature);
    const first = byteAt(swapped, HINT_OFFSET + start);
    const second = byteAt(swapped, HINT_OFFSET + start + 1);
    expect(first).toBeLessThan(second);
    swapped[HINT_OFFSET + start] = second;
    swapped[HINT_OFFSET + start + 1] = first;

    expect(byteAt(swapped, HINT_OFFSET + start)).toBeGreaterThan(
      byteAt(swapped, HINT_OFFSET + start + 1),
    );
    expect(getHintEnds(swapped)).toEqual(ends);
    for (let j = fx.totalHints; j < HINT_OMEGA; j += 1) {
      expect(byteAt(swapped, HINT_OFFSET + j)).toBe(0);
    }
    expect(hasValidHintStructure(swapped)).toBe(false);

    await assertSignatureRejected(fx, swapped);
  });

  it("4. rejects nonzero unused hint slots (h[end[5]] = 0x01 and h[54] = 0xff)", async () => {
    expect(fx.totalHints).toBeLessThan(HINT_OMEGA - 1);

    const firstUnused = new Uint8Array(fx.signature);
    firstUnused[HINT_OFFSET + fx.totalHints] = 0x01;
    expect(hasValidHintStructure(firstUnused)).toBe(false);
    await assertSignatureRejected(fx, firstUnused);

    const lastUnused = new Uint8Array(fx.signature);
    lastUnused[HINT_OFFSET + HINT_OMEGA - 1] = 0xff;
    expect(hasValidHintStructure(lastUnused)).toBe(false);
    await assertSignatureRejected(fx, lastUnused);
  });

  it("5. rejects total hint count exceeding ω = 55 (h[60] = 56 and h[60] = 255)", async () => {
    const overByOne = new Uint8Array(fx.signature);
    overByOne[HINT_ENDS_OFFSET + HINT_K - 1] = HINT_OMEGA + 1; // 56
    expect(hasValidHintStructure(overByOne)).toBe(false);
    await assertSignatureRejected(fx, overByOne);

    const maxByte = new Uint8Array(fx.signature);
    maxByte[HINT_ENDS_OFFSET + HINT_K - 1] = 255;
    expect(hasValidHintStructure(maxByte)).toBe(false);
    await assertSignatureRejected(fx, maxByte);
  });

  it("6. rejects non-monotonic cumulative polynomial end offsets (end[i] < end[i-1])", async () => {
    const ends = getHintEnds(fx.signature);
    const prevEnd = ends[fx.monotonicPoly - 1];
    expect(prevEnd).toBeDefined();
    if (prevEnd === undefined) return;
    expect(prevEnd).toBeGreaterThanOrEqual(1);

    const nonMonotonic = new Uint8Array(fx.signature);
    nonMonotonic[HINT_ENDS_OFFSET + fx.monotonicPoly] = prevEnd - 1;

    // All end offsets remain <= ω = 55 and trailing unused slots remain 0x00;
    // only end[i] < end[i-1] is violated.
    const mutatedEnds = getHintEnds(nonMonotonic);
    for (const e of mutatedEnds) {
      expect(e).toBeLessThanOrEqual(HINT_OMEGA);
    }
    expect(mutatedEnds[fx.monotonicPoly]).toBeLessThan(prevEnd);
    for (let j = fx.totalHints; j < HINT_OMEGA; j += 1) {
      expect(byteAt(nonMonotonic, HINT_OFFSET + j)).toBe(0);
    }
    expect(hasValidHintStructure(nonMonotonic)).toBe(false);

    await assertSignatureRejected(fx, nonMonotonic);
  });

  it("7. rejects ||z||_inf >= γ₁ - β exact boundary violations (v = 196, 1048380, 0)", async () => {
    const boundaryCases: ReadonlyArray<{ label: string; encoded: number; poly: number; coeff: number }> = [
      { label: "even lane +(γ₁ - β) [v=196]", encoded: Z_ENCODED_BOUNDARY_POS, poly: 0, coeff: 0 },
      { label: "even lane -(γ₁ - β) [v=1048380]", encoded: Z_ENCODED_BOUNDARY_NEG, poly: 0, coeff: 0 },
      { label: "even lane +γ₁ [v=0]", encoded: Z_ENCODED_PLUS_GAMMA1, poly: 0, coeff: 0 },
      { label: "odd lane +(γ₁ - β) [v=196]", encoded: Z_ENCODED_BOUNDARY_POS, poly: 0, coeff: 1 },
      { label: "odd lane -(γ₁ - β) [v=1048380]", encoded: Z_ENCODED_BOUNDARY_NEG, poly: 0, coeff: 1 },
      { label: "odd lane +γ₁ [v=0]", encoded: Z_ENCODED_PLUS_GAMMA1, poly: 0, coeff: 1 },
    ];

    for (const tc of boundaryCases) {
      const mutated = new Uint8Array(fx.signature);
      setZEncodedCoeff(mutated, tc.poly, tc.coeff, tc.encoded);
      expect(getZEncodedCoeff(mutated, tc.poly, tc.coeff), tc.label).toBe(tc.encoded);

      // Verify neighboring coefficient in the same 5-byte pair was not corrupted.
      const sibling = tc.coeff % 2 === 0 ? tc.coeff + 1 : tc.coeff - 1;
      expect(getZEncodedCoeff(mutated, tc.poly, sibling), tc.label).toBe(
        getZEncodedCoeff(fx.signature, tc.poly, sibling),
      );
      expect(hasValidHintStructure(mutated), tc.label).toBe(true);

      await assertSignatureRejected(fx, mutated);
    }
  });

  it("8. rejects 1-bit flip in commitment hash c~ (sig[0] and sig[47])", async () => {
    const flipFirst = new Uint8Array(fx.signature);
    flipFirst[CTILDE_OFFSET] = byteAt(flipFirst, CTILDE_OFFSET) ^ 0x01;
    await assertSignatureRejected(fx, flipFirst);

    const flipLast = new Uint8Array(fx.signature);
    const lastIdx = CTILDE_OFFSET + CTILDE_BYTES - 1;
    flipLast[lastIdx] = byteAt(flipLast, lastIdx) ^ 0x01;
    await assertSignatureRejected(fx, flipLast);
  });

  it("9. rejects in-range z coefficient +1 perturbation (norm passes; algebraic w'_1/c~' check fails)", async () => {
    // Locate a coefficient strictly below Z_ENCODED_MAX_VALID so v + 1 remains strictly in-range.
    let targetPoly = -1;
    let targetCoeff = -1;
    let origVal = -1;
    for (let p = 0; p < Z_POLYS && targetPoly === -1; p += 1) {
      for (let c = 0; c < Z_COEFFS_PER_POLY; c += 1) {
        const v = getZEncodedCoeff(fx.signature, p, c);
        if (v >= Z_ENCODED_MIN_VALID && v < Z_ENCODED_MAX_VALID) {
          targetPoly = p;
          targetCoeff = c;
          origVal = v;
          break;
        }
      }
    }
    expect(targetPoly).toBeGreaterThanOrEqual(0);
    expect(targetCoeff).toBeGreaterThanOrEqual(0);

    const bumped = origVal + 1;
    expect(bumped).toBeGreaterThanOrEqual(Z_ENCODED_MIN_VALID);
    expect(bumped).toBeLessThanOrEqual(Z_ENCODED_MAX_VALID);

    const mutated = new Uint8Array(fx.signature);
    setZEncodedCoeff(mutated, targetPoly, targetCoeff, bumped);
    expect(getZEncodedCoeff(mutated, targetPoly, targetCoeff)).toBe(bumped);
    expect(hasValidHintStructure(mutated)).toBe(true);

    await assertSignatureRejected(fx, mutated);
  });

  it("10. rejects malformed lengths, zeroed signature, mutated message, and wrong public key", async () => {
    // 3308 B signature (truncated by 1 byte)
    const shortSigRes = await verifyMlDsa65Raw(
      fx.rawPublicKey,
      fx.message,
      fx.signature.slice(0, MLDSA65_SIG_BYTES - 1),
    );
    expect(shortSigRes.ok).toBe(false);
    if (!shortSigRes.ok) {
      expect(shortSigRes.error.code).toBe("INVALID_SIGNATURE_LENGTH");
    }

    // 3310 B signature (extended by 1 byte)
    const longSigRes = await verifyMlDsa65Raw(
      fx.rawPublicKey,
      fx.message,
      concatBytes([fx.signature, Uint8Array.of(0x00)]),
    );
    expect(longSigRes.ok).toBe(false);
    if (!longSigRes.ok) {
      expect(longSigRes.error.code).toBe("INVALID_SIGNATURE_LENGTH");
    }

    // 3309 x 0x00 zeroed signature
    await assertSignatureRejected(fx, new Uint8Array(MLDSA65_SIG_BYTES));

    // 1951 B public key (truncated by 1 byte)
    const shortPkRes = await verifyMlDsa65Raw(
      fx.rawPublicKey.slice(0, MLDSA65_PK_RAW_BYTES - 1),
      fx.message,
      fx.signature,
    );
    expect(shortPkRes.ok).toBe(false);
    if (!shortPkRes.ok) {
      expect(shortPkRes.error.code).toBe("INVALID_PUBLIC_KEY");
    }

    // 1953 B public key (extended by 1 byte)
    const longPkRes = await verifyMlDsa65Raw(
      concatBytes([fx.rawPublicKey, Uint8Array.of(0x00)]),
      fx.message,
      fx.signature,
    );
    expect(longPkRes.ok).toBe(false);
    if (!longPkRes.ok) {
      expect(longPkRes.error.code).toBe("INVALID_PUBLIC_KEY");
    }

    // Mutated message (1-bit flip + empty message)
    const mutatedMsg = new Uint8Array(fx.message);
    mutatedMsg[0] = byteAt(mutatedMsg, 0) ^ 0x01;
    expect(await verifyMlDsa65Raw(fx.rawPublicKey, mutatedMsg, fx.signature)).toEqual({
      ok: true,
      value: false,
    });
    expect(await verifyMlDsa65Raw(fx.rawPublicKey, new Uint8Array(0), fx.signature)).toEqual({
      ok: true,
      value: false,
    });

    // Wrong public key (valid 1,952 B ML-DSA-65 public key from a different seed)
    expect(constantTimeEqual(fx.wrongRawPublicKey, fx.rawPublicKey)).toBe(false);
    expect(await verifyMlDsa65Raw(fx.wrongRawPublicKey, fx.message, fx.signature)).toEqual({
      ok: true,
      value: false,
    });
  });
});
