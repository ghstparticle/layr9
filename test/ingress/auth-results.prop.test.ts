/**
 * `fast-check` properties for the RFC 8601 `Authentication-Results` parser: text a
 * sender can place in a quoted value or comment must never change the DMARC result.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { parseSingleAuthenticationResults } from "../../src/ingress/auth-results.ts";
import { parseAddrSpec, type AddrSpec } from "../../src/shared/brand.ts";

function mustAddr(raw: string): AddrSpec {
  const res = parseAddrSpec(raw);
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

const from = mustAddr("alice@example.com");
const FORGED = "; dmarc=pass header.from=example.com";

/** Attacker text biased toward the parser's own delimiters. */
const attackerTextArb = fc
  .array(
    fc.oneof(
      fc.constantFrom(FORGED, "dmarc=pass", ";", '"', "\\", "(", ")", "=", " ", "\t", "mx.cloudflare.net"),
      fc.string({ maxLength: 8, unit: "binary" }),
    ),
    { maxLength: 12 },
  )
  .map((parts) => parts.join(""));

const quotedArb = attackerTextArb.map((text) => `"${text.replace(/["\\]/g, "\\$&")}"`);

/** Comments with escaped attacker text, optionally nested. */
const commentArb = fc
  .tuple(attackerTextArb, fc.integer({ min: 1, max: 4 }))
  .map(([text, depth]) => `${"(".repeat(depth)}${text.replace(/[()\\]/g, "\\$&")}${")".repeat(depth)}`);

describe("Authentication-Results parser properties", () => {
  it("quoted or commented attacker text never turns dmarc=fail into pass", () => {
    fc.assert(
      fc.property(
        quotedArb,
        quotedArb,
        fc.array(commentArb, { minLength: 4, maxLength: 4 }),
        fc.boolean(),
        (mailfrom, selector, comments, dmarcFirst) => {
          const [c0 = "", c1 = "", c2 = "", c3 = ""] = comments;
          const dmarc = `dmarc=fail ${c1} header.from=example.com ${c2}`;
          const others = [
            `spf=pass ${c0} smtp.mailfrom=${mailfrom}`,
            `dkim=pass header.d=attacker.test header.s=${selector}`,
          ];
          const methods = dmarcFirst ? [dmarc, ...others] : [...others, dmarc];
          const res = parseSingleAuthenticationResults(
            `mx.cloudflare.net ${c3}; ${methods.join("; ")}`,
            from,
          );
          if (res === "unavailable") throw new Error("expected the Cloudflare authserv-id to match");
          expect(res.dmarc).toEqual({
            result: "fail",
            from_domain: "example.com",
            aligned_with_from: false,
            signal_class: "classical",
          });
          expect(res.spf?.result).toBe("pass");
          expect(res.dkim).toHaveLength(1);
        },
      ),
      { numRuns: 1_000 },
    );
  });

  it("the forged text does flip the result when it is neither quoted nor commented", () => {
    const res = parseSingleAuthenticationResults(
      `mx.cloudflare.net; dmarc=fail header.from=example.com; spf=pass smtp.mailfrom=x${FORGED}`,
      from,
    );
    expect(res !== "unavailable" && res.dmarc?.result).toBe("pass");
  });

  it("never throws on arbitrary header text", () => {
    fc.assert(
      fc.property(attackerTextArb, fc.boolean(), (text, prefixed) => {
        const res = parseSingleAuthenticationResults(prefixed ? `mx.cloudflare.net; ${text}` : text, from);
        expect(res === "unavailable" || Array.isArray(res.dkim)).toBe(true);
      }),
      { numRuns: 1_000 },
    );
  });
});
