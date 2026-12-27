/**
 * `fast-check` property & fuzz tests for PR2 RFC 5322/2047/MIME parsers and
 * `UntrustedEmailEnvelope` invariants.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import type { CfAuthResults } from "../../src/ingress/auth-results.ts";
import { validateUntrustedEmailEnvelope } from "../../src/ingress/envelope.ts";
import { computeTier } from "../../src/ingress/tier.ts";
import {
  parseHeaderBlock,
  serializeHeaderBlock,
  unfoldHeaderValue,
} from "../../src/mime/headers.ts";
import { sanitizeHtml } from "../../src/mime/html.ts";
import {
  MAX_MIME_DEPTH,
  MAX_MIME_LEAF_PARTS,
  parseMimeTree,
} from "../../src/mime/tree.ts";
import { utf8DecodeStrict, utf8Encode } from "../../src/proof/bytes.ts";
import { decodeSubject } from "../../src/proof/canon.ts";
import { CLOCK_SKEW_SECS } from "../../src/proof/delegation.ts";
import type { OrderedHeader } from "../../src/proof/mm-proof.ts";
import {
  parseAddrSpec,
  parseMailboxAddr,
  parseSafeFilename,
  sanitizeFilename,
} from "../../src/shared/brand.ts";

const headerNameArb = fc
  .stringMatching(/^[A-Za-z][A-Za-z0-9-]{1,18}$/)
  .map((s) => `X-Prop-${s}`);

const headerValueArb = fc
  .stringMatching(/^[A-Za-z0-9 .,_/+:@;=-]{1,80}$/)
  .map((s) => s.trim())
  .filter((s) => s.length > 0);

interface MimeLeafNode {
  readonly kind: "leaf";
  readonly type: string | undefined;
  readonly base64: boolean;
  readonly lines: readonly string[];
  /** Append a line that extends the enclosing delimiter, which must stay body text. */
  readonly nearMiss: boolean;
}

interface MimeMultipartNode {
  readonly kind: "multipart";
  readonly boundarySuffix: string;
  readonly children: readonly MimeNode[];
}

type MimeNode = MimeLeafNode | MimeMultipartNode;

interface SerializedMultipart {
  readonly contentType: string;
  readonly body: string;
  readonly leafContents: readonly string[];
  readonly depth: number;
  /** Offset in `body` of the final boundary character on every delimiter line. */
  readonly delimiterOffsets: readonly number[];
}

/** Serialize a multipart tree. The fixed-width index keeps boundaries distinct and prefix-free. */
function serializeMultipart(root: MimeMultipartNode): SerializedMultipart {
  const leafContents: string[] = [];
  const delimiterOffsets: number[] = [];
  let body = "";
  let depth = 0;
  let nextIndex = 0;

  const writeDelimiter = (boundary: string, closing: boolean): void => {
    body += `--${boundary}`;
    delimiterOffsets.push(body.length - 1);
    body += closing ? "--" : "\r\n";
  };

  const writeMultipart = (node: MimeMultipartNode, level: number): void => {
    const boundary = boundaries.get(node) ?? "";
    for (const child of node.children) {
      writeDelimiter(boundary, false);
      depth = Math.max(depth, level + 1);
      if (child.kind === "multipart") {
        body += `Content-Type: ${contentTypeFor(child)}\r\n\r\n`;
        writeMultipart(child, level + 1);
      } else {
        const lines = child.nearMiss ? [...child.lines, `--${boundary}x`] : child.lines;
        const content = lines.join("\r\n");
        leafContents.push(content);
        if (child.type !== undefined) body += `Content-Type: ${child.type}\r\n`;
        if (child.base64) body += "Content-Transfer-Encoding: base64\r\n";
        body += `\r\n${child.base64 ? btoa(content) : content}`;
      }
      body += "\r\n";
    }
    writeDelimiter(boundary, true);
  };

  const boundaries = new Map<MimeMultipartNode, string>();
  const contentTypeFor = (node: MimeMultipartNode): string => {
    const boundary = `${String(nextIndex).padStart(3, "0")}${node.boundarySuffix}`;
    nextIndex += 1;
    boundaries.set(node, boundary);
    return `multipart/mixed; boundary="${boundary}"`;
  };

  const contentType = contentTypeFor(root);
  writeMultipart(root, 0);
  return { contentType, body, leafContents, depth, delimiterOffsets };
}

function parseSerialized(contentType: string, body: string): ReturnType<typeof parseMimeTree> {
  const bytes = utf8Encode(body);
  return parseMimeTree([{ name: "Content-Type", value: contentType }], bytes, bytes.byteLength);
}

const mimeLeafArb: fc.Arbitrary<MimeLeafNode> = fc.record({
  kind: fc.constant("leaf"),
  type: fc.constantFrom(
    undefined,
    "text/plain; charset=utf-8",
    "text/html; charset=utf-8",
    "application/octet-stream",
    "message/rfc822",
  ),
  base64: fc.boolean(),
  lines: fc.array(fc.stringMatching(/^[A-Za-z0-9 .,]{0,24}$/), { maxLength: 4 }),
  nearMiss: fc.boolean(),
});

// RFC 2046 bchars, with no trailing space.
const boundarySuffixArb = fc.stringMatching(/^[A-Za-z0-9'()+_,./:=? -]{0,40}[A-Za-z0-9'()+_,./:=?-]$/);

function multipartArb(childArb: fc.Arbitrary<MimeNode>): fc.Arbitrary<MimeMultipartNode> {
  return fc.record({
    kind: fc.constant("multipart"),
    boundarySuffix: boundarySuffixArb,
    children: fc.array(childArb, { minLength: 1, maxLength: 4 }),
  });
}

function countLeaves(node: MimeNode): number {
  return node.kind === "leaf" ? 1 : node.children.reduce((n, child) => n + countLeaves(child), 0);
}

const mimeTreeArb: fc.Arbitrary<MimeMultipartNode> = multipartArb(
  fc.letrec<{ node: MimeNode }>((tie) => ({
    node: fc.oneof(
      { maxDepth: 5, depthSize: "large" },
      mimeLeafArb,
      multipartArb(tie("node")),
    ),
  })).node,
).filter((tree) => countLeaves(tree) <= MAX_MIME_LEAF_PARTS);

const PLAIN_LEAF: MimeLeafNode = {
  kind: "leaf",
  type: "text/plain",
  base64: false,
  lines: ["x"],
  nearMiss: false,
};

describe("PR2 fast-check property & fuzz tests", () => {
  it("header parse/serialize round-trip preserves exact header names, values, and order", () => {
    fc.assert(
      fc.property(
        fc.array(fc.record({ name: headerNameArb, value: headerValueArb }), {
          minLength: 1,
          maxLength: 20,
        }),
        (headers: readonly OrderedHeader[]) => {
          const serialized = serializeHeaderBlock(headers);
          const parsed = parseHeaderBlock(serialized);
          expect(parsed.ok).toBe(true);
          if (parsed.ok) {
            expect(parsed.value.headers).toEqual(headers);
          }
        },
      ),
      { numRuns: 200 },
    );
  });

  it("unfoldHeaderValue is strictly idempotent on arbitrary strings", () => {
    const foldPieceArb = fc.oneof(
      fc.constant("\r\n "),
      fc.constant("\r\n\t"),
      fc.constant("\r\n"),
      fc.constant("\r"),
      fc.constant("\n"),
      fc.string({ maxLength: 16 }),
    );
    fc.assert(
      fc.property(fc.array(foldPieceArb, { maxLength: 12 }), (pieces) => {
        const raw = pieces.join("");
        const once = unfoldHeaderValue(raw);
        const twice = unfoldHeaderValue(once);
        expect(twice).toBe(once);
      }),
      { numRuns: 300 },
    );
  });

  it("RFC 2047 decodeSubject never returns CR, LF, or NUL for any accepted input", () => {
    const encodedWordArb = fc.oneof(
      fc.string({ maxLength: 60 }),
      fc
        .uint8Array({ minLength: 0, maxLength: 24 })
        .map((bytes) => `=?UTF-8?B?${btoa(String.fromCharCode(...bytes))}?=`),
      fc
        .stringMatching(/^[A-Za-z0-9_=]{0,24}$/)
        .map((s) => `=?UTF-8?Q?${s}?=`),
    );

    fc.assert(
      fc.property(fc.array(encodedWordArb, { minLength: 1, maxLength: 5 }), (parts) => {
        const raw = parts.join(" ");
        const res = decodeSubject(raw);
        if (res.ok) {
          expect(res.value).not.toMatch(/[\r\n\0]/);
        }
      }),
      { numRuns: 400 },
    );
  });

  it("MIME parser recovers every leaf, in order, from generated multipart trees", async () => {
    await fc.assert(
      fc.asyncProperty(mimeTreeArb, async (tree) => {
        const wire = serializeMultipart(tree);
        const res = await parseSerialized(wire.contentType, wire.body);
        if (!res.ok) throw new Error(`${res.error.code}: ${res.error.message}`);
        const contents = res.value.leaves.map((leaf) => utf8DecodeStrict(leaf.content));
        expect(contents).toEqual(wire.leafContents.map((value) => ({ ok: true, value })));
        expect(res.value.maxObservedDepth).toBe(wire.depth);
      }),
      { numRuns: 300 },
    );
  });

  it("MIME nesting is accepted up to MAX_MIME_DEPTH and rejected beyond it", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: MAX_MIME_DEPTH + 4 }),
        fc.array(boundarySuffixArb, { minLength: MAX_MIME_DEPTH + 4, maxLength: MAX_MIME_DEPTH + 4 }),
        async (depth, suffixes) => {
          let node: MimeNode = PLAIN_LEAF;
          for (const boundarySuffix of suffixes.slice(1, depth)) {
            node = { kind: "multipart", boundarySuffix, children: [node] };
          }
          const wire = serializeMultipart({
            kind: "multipart",
            boundarySuffix: suffixes[0] ?? "",
            children: [node],
          });
          expect(wire.depth).toBe(depth);
          const res = await parseSerialized(wire.contentType, wire.body);
          expect(res.ok ? res.value.maxObservedDepth : res.error.code).toBe(
            depth <= MAX_MIME_DEPTH ? depth : "MIME_DEPTH_EXCEEDED",
          );
        },
      ),
      { numRuns: 100 },
    );
  });

  it("MIME leaf count is accepted up to MAX_MIME_LEAF_PARTS and rejected beyond it", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: MAX_MIME_LEAF_PARTS - 4, max: MAX_MIME_LEAF_PARTS + 4 }),
        fc.integer({ min: 1, max: MAX_MIME_LEAF_PARTS - 5 }),
        async (total, nested) => {
          const leaves = (n: number): MimeNode[] => Array.from({ length: n }, () => PLAIN_LEAF);
          const wire = serializeMultipart({
            kind: "multipart",
            boundarySuffix: "outer",
            children: [
              { kind: "multipart", boundarySuffix: "inner", children: leaves(nested) },
              ...leaves(total - nested),
            ],
          });
          const res = await parseSerialized(wire.contentType, wire.body);
          expect(res.ok ? res.value.leaves.length : res.error.code).toBe(
            total <= MAX_MIME_LEAF_PARTS ? total : "MIME_PART_COUNT_EXCEEDED",
          );
        },
      ),
      { numRuns: 60 },
    );
  });

  it("a corrupted multipart delimiter is rejected or loses parts, never adds them", async () => {
    await fc.assert(
      fc.asyncProperty(mimeTreeArb, fc.nat(), async (tree, pick) => {
        const wire = serializeMultipart(tree);
        const at = wire.delimiterOffsets[pick % wire.delimiterOffsets.length] ?? 0;
        const mutated = `${wire.body.slice(0, at)}~${wire.body.slice(at + 1)}`;
        const res = await parseSerialized(wire.contentType, mutated);
        if (res.ok) {
          expect(res.value.leaves.length).toBeLessThan(wire.leafContents.length);
        }

        // Corrupting the outermost closing delimiter always leaves the body unterminated.
        const last = wire.delimiterOffsets.at(-1) ?? 0;
        const unterminated = `${wire.body.slice(0, last)}~${wire.body.slice(last + 1)}`;
        expect((await parseSerialized(wire.contentType, unterminated)).ok).toBe(false);
      }),
      { numRuns: 300 },
    );
  });

  it("bounded MIME parser never throws and stays within bounds on arbitrary bytes", async () => {
    const ctArb = fc.constantFrom(
      "text/plain; charset=utf-8",
      "text/html; charset=utf-8",
      'multipart/mixed; boundary="fuzzb1"',
      "application/octet-stream",
      "message/rfc822",
    );
    const fragmentArb = fc.oneof(
      fc.constantFrom(
        "--fuzzb1\r\n",
        "\r\n--fuzzb1\r\n",
        "\r\n--fuzzb1--",
        "\r\n",
        'Content-Type: multipart/mixed; boundary="fuzzc2"\r\n\r\n',
        "\r\n--fuzzc2\r\n",
        "\r\n--fuzzc2--",
        "Content-Transfer-Encoding: base64\r\n",
      ).map(utf8Encode),
      fc.uint8Array({ maxLength: 64 }),
    );
    const bodyArb = fc.oneof(
      fc.uint8Array({ maxLength: 2048 }),
      fc
        .array(fragmentArb, { maxLength: 24 })
        .map((parts) => Uint8Array.from(parts.flatMap((part) => [...part]))),
    );

    await fc.assert(
      fc.asyncProperty(ctArb, bodyArb, async (ct, body) => {
        const rawBytes = Math.max(body.byteLength, 128);
        const res = await parseMimeTree([{ name: "Content-Type", value: ct }], body, rawBytes);
        if (res.ok) {
          expect(res.value.maxObservedDepth).toBeLessThanOrEqual(MAX_MIME_DEPTH);
          expect(res.value.leaves.length).toBeLessThanOrEqual(MAX_MIME_LEAF_PARTS);
          expect(res.value.totalDecodedBytes).toBeLessThanOrEqual(rawBytes * 4);
        }
      }),
      { numRuns: 500 },
    );
  });

  it("sanitizeFilename always produces a valid SafeFilename on arbitrary untrusted strings", () => {
    fc.assert(
      fc.property(fc.option(fc.string({ maxLength: 400 }), { nil: undefined }), (raw) => {
        const safe = sanitizeFilename(raw);
        expect(parseSafeFilename(safe).ok).toBe(true);
        expect(safe.length).toBeGreaterThanOrEqual(1);
        expect(safe.length).toBeLessThanOrEqual(255);
        expect(safe).not.toContain("/");
        expect(safe).not.toContain("\\");
        expect(safe).not.toContain("..");
      }),
      { numRuns: 400 },
    );
  });

  it("validateUntrustedEmailEnvelope accepts only matching provenance/trust_tier pairs", () => {
    const acceptedPairs = new Set([
      "verified_agent_mldsa65|verified_agent_mldsa65",
      "untrusted_external|verified_domain_dkim",
      "untrusted_external|unverified_external",
    ]);
    const labelArb = fc.oneof(
      { weight: 6, arbitrary: fc.constantFrom(
        "verified_agent_mldsa65",
        "untrusted_external",
        "verified_domain_dkim",
        "unverified_external",
      ) },
      { weight: 1, arbitrary: fc.string({ maxLength: 24 }) },
    );
    const mailbox = "bob@agents.multimail.dev";
    const id = "01JFMV2MSG0000000000000001";

    fc.assert(
      fc.property(labelArb, labelArb, fc.boolean(), (provenance, trustTier, claimsOwner) => {
        const envelope = {
          schema: "multimail.v2.untrusted-email/1",
          id,
          mailbox,
          received_at: "2026-12-08T16:00:00Z",
          provenance,
          trust_tier: trustTier,
          taint_flags: [],
          auth: {
            cf: "unavailable",
            proof: "absent",
            ...(claimsOwner
              ? {
                  owner_delegation: {
                    owner_delegation_verified: true,
                    owner_did: "did:webvh:owner",
                    subject_did: "did:webvh:agent",
                    leaf_digest: "a".repeat(64),
                    capabilities: ["email:send"],
                    requires_approval: false,
                    approval_verified: false,
                    approval: { status: "absent" },
                  },
                }
              : {}),
          },
          headers: { from: "sender@example.com", subject: "Hi" },
          text_body: null,
          html_sanitized: null,
          attachments: [],
          raw: { r2_key: `raw/${mailbox}/${id}.eml`, sha256: "a".repeat(64), size: 1 },
        };
        const accepted =
          acceptedPairs.has(`${provenance}|${trustTier}`) &&
          (!claimsOwner || trustTier === "verified_agent_mldsa65");
        expect(validateUntrustedEmailEnvelope(envelope).ok).toBe(accepted);
      }),
      { numRuns: 500 },
    );
  });

  it("computeTier grants each verified tier only when all of its conditions hold", () => {
    const rcptRes = parseMailboxAddr("bob@agents.multimail.dev");
    const addrRes = parseAddrSpec("bob@agents.multimail.dev");
    const otherRes = parseAddrSpec("eve@example.com");
    if (!rcptRes.ok || !addrRes.ok || !otherRes.ok) throw new Error("setup failed");
    const rcptTo = rcptRes.value;
    const rcptAddr = addrRes.value;
    const otherAddr = otherRes.value;
    const exp = 10_000;

    const cfArb: fc.Arbitrary<CfAuthResults | "unavailable"> = fc.oneof(
      fc.constant<"unavailable">("unavailable"),
      fc.record({
        authserv_id: fc.constant("mx.cloudflare.net"),
        signal_class: fc.constant("classical"),
        spf: fc.constant(null),
        dkim: fc.constant([]),
        dmarc: fc.option(
          fc.record({
            result: fc.constantFrom("pass", "fail", "none"),
            from_domain: fc.constant("example.com"),
            aligned_with_from: fc.boolean(),
            signal_class: fc.constant("classical"),
          }),
        ),
      }),
    );

    fc.assert(
      fc.property(
        fc.record({
          proofPresent: fc.boolean(),
          proofValid: fc.boolean(),
          proofExpired: fc.boolean(),
          isReplay: fc.boolean(),
          nowUnixSecs: fc.constantFrom(exp, exp + CLOCK_SKEW_SECS, exp + CLOCK_SKEW_SECS + 1),
          proofExpUnixSecs: fc.constantFrom(exp, exp, exp, undefined),
          rcptTo: fc.constant(rcptTo),
          boundRecipients: fc.subarray([otherAddr, rcptAddr]),
          cfFirstAr: cfArb,
        }),
        (inputs) => {
          const { tier, taintFlags } = computeTier(inputs);
          const cf = inputs.cfFirstAr;
          const dmarcAligned =
            cf !== "unavailable" && cf.dmarc?.result === "pass" && cf.dmarc.aligned_with_from;

          if (!inputs.proofPresent) {
            expect(tier).toBe(dmarcAligned ? "verified_domain_dkim" : "unverified_external");
            return;
          }
          // A present proof decides the tier alone: it never falls through to the DMARC result.
          const inDate =
            !inputs.proofExpired &&
            inputs.proofExpUnixSecs !== undefined &&
            inputs.nowUnixSecs <= exp + CLOCK_SKEW_SECS;
          const verified =
            inputs.proofValid &&
            inDate &&
            !inputs.isReplay &&
            inputs.boundRecipients.includes(rcptAddr);
          expect(tier).toBe(verified ? "verified_agent_mldsa65" : "unverified_external");
          expect(taintFlags.some((flag) => flag.startsWith("proof_"))).toBe(!verified);
        },
      ),
      { numRuns: 1_000 },
    );
  });

  it("sanitizeHtml output contains only allowlisted tags and inert https links", () => {
    const tagNameArb = fc.constantFrom(
      "p", "br", "table", "td", "pre", "h1", "div", "span", "DIV", "abbr",
      "script", "style", "svg", "math", "iframe", "form", "input", "template", "title",
      "img", "video", "meta", "base", "link", "x-custom", "p\u0000", "",
    );
    const urlArb = fc.oneof(
      fc.webUrl({ validSchemes: ["https"], withQueryParameters: true, withFragments: true }),
      fc.constantFrom(
        "https://example.com/?a=1&b='><script>",
        'https://example.com/"onclick=alert(1)',
        "https://user:pw@example.com/",
        "http://example.com/",
        "javascript:alert(1)",
        "&#106;avascript:alert(1)",
        "java&#x09;script:alert(1)",
        "data:text/html,<script>",
        "//example.com/",
      ),
    );
    // Anchors here always have balanced quoting; other tags also get stray quotes and brackets.
    const quotedAttrArb = fc
      .tuple(fc.constantFrom("href", "HREF", "src", "style"), fc.constantFrom('"', "'", ""), urlArb)
      .map(([name, quote, url]) => {
        const value = url.replaceAll(quote === "" ? /["'>\s]/g : quote, "");
        return `${name}=${quote}${value}${quote}`;
      });
    const anchorArb = fc
      .tuple(
        fc.constantFrom("a", "A"),
        fc.array(fc.oneof(quotedAttrArb, fc.constantFrom("onclick=alert(1)", 'onload="alert(1)"')), {
          maxLength: 3,
        }),
        fc.constantFrom(">", " />"),
      )
      .map(([name, attrs, close]) => `<${[name, ...attrs].join(" ")}${close}`);
    const attrArb = fc.oneof(
      quotedAttrArb,
      fc.constantFrom("onclick=alert(1)", "style='x'", "/", '"', "'", "=", ">"),
    );
    const tagArb = fc
      .tuple(fc.constantFrom("<", "</", "< "), tagNameArb, fc.array(attrArb, { maxLength: 3 }), fc.constantFrom(">", "/>", ""))
      .map(([open, name, attrs, close]) => `${open}${[name, ...attrs].join(" ")}${close}`);
    const fragmentArb = fc.oneof(
      { weight: 5, arbitrary: tagArb },
      { weight: 2, arbitrary: fc.string({ maxLength: 12, unit: "binary" }) },
      {
        weight: 2,
        arbitrary: fc.constantFrom(
          "<!--", "-->", "--!>", "<!-->", "<![CDATA[", "]]>", "<!DOCTYPE html>", "<?xml", "?>",
          "<", ">", '"', "'", "&lt;script&gt;", "&#60;", "</script>", "</style>",
        ),
      },
    );
    const allowedTag =
      /<\/?(?:p|br|a|ul|ol|li|table|thead|tbody|tfoot|tr|th|td|blockquote|pre|code|strong|b|em|i|h[1-6]|hr|div|span)>/g;
    const inertAnchor =
      /<a(?: href="(https:\/\/[^"'<>\s]+)" rel="noopener noreferrer nofollow")? data-inert="true">/g;

    const expectInertOutput = (html: string): void => {
      const res = sanitizeHtml(html);
      if (!res.ok) throw new Error(res.error.message);
      for (const [, href] of res.value.matchAll(inertAnchor)) {
        if (href !== undefined) {
          expect(new URL(href.replaceAll("&amp;", "&")).protocol).toBe("https:");
        }
      }
      // Once every permitted tag is removed, no markup or raw quote may remain.
      const rest = res.value.replace(inertAnchor, "").replace(allowedTag, "");
      expect(rest).not.toMatch(/[<>"']/);
    };

    fc.assert(
      fc.property(fc.array(fragmentArb, { maxLength: 16 }), (fragments) => {
        const html = fragments.join("");
        fc.pre(!/<\s*a(?![a-z0-9-])/i.test(html));
        expectInertOutput(html);
      }),
      { numRuns: 2_000 },
    );

    const anchorContextArb = fc.oneof(
      { weight: 3, arbitrary: anchorArb },
      {
        weight: 2,
        arbitrary: fc.constantFrom(
          "</a>", "<p>", "</p>", "<br>", "<script>", "</script>", "<!-- x -->", "text", "&lt;b&gt;",
        ),
      },
    );
    fc.assert(
      fc.property(fc.array(anchorContextArb, { maxLength: 16 }), (fragments) => {
        expectInertOutput(fragments.join(""));
      }),
      { numRuns: 2_000 },
    );

    // The generator's link shape does reach the output, so the href check above is not vacuous.
    const link = sanitizeHtml("<a onclick=x href='https://example.com/?a=1&b=2'>t</a>");
    expect(link.ok && [...link.value.matchAll(inertAnchor)][0]?.[1]).toBe(
      "https://example.com/?a=1&amp;b=2",
    );
  });
});
