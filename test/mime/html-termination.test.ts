/**
 * Termination and output-allowlist tests for `sanitizeHtml` on malformed markup.
 *
 * A non-terminating parser blocks the event loop, so a regression here shows up as a
 * hung test run rather than a failed assertion.
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { sanitizeHtml } from "../../src/mime/html.ts";

/** Generous for slow CI; every input below should take a few milliseconds at most. */
const MAX_ELAPSED_MS = 1_000;

const INERT_ANCHOR = '<a data-inert="true"></a>';

/** Every tag the sanitizer may emit. `href` values are escaped, so contain no quotes or angle brackets. */
const SAFE_TAG =
  /<\/?(?:p|a|ul|ol|li|table|thead|tbody|tfoot|tr|th|td|blockquote|pre|code|strong|b|em|i|h[1-6]|div|span)>|<(?:br|hr)>|<a data-inert="true">|<a href="https:\/\/[^"'<>]+" rel="noopener noreferrer nofollow" data-inert="true">/g;

function expectSafeOutput(out: string): void {
  // `<a>` without `data-inert` is never emitted.
  expect(out).not.toContain("<a>");
  // Once the allowed tags are removed, only escaped text may remain.
  expect(out.replace(SAFE_TAG, "")).not.toMatch(/[<>"']/);
}

function sanitizeOk(input: string): string {
  const res = sanitizeHtml(input);
  if (!res.ok) throw new Error(`unexpected ${res.error.code}`);
  expectSafeOutput(res.value);
  return res.value;
}

describe("sanitizeHtml termination on malformed markup", () => {
  it.each([
    [`<a '>'>`, INERT_ANCHOR],
    [`<a ">">`, INERT_ANCHOR],
    [`<a x=1 '>'>`, INERT_ANCHOR],
    [`<a '>>>>'>`, INERT_ANCHOR],
    [`<a '>='>`, INERT_ANCHOR],
    [`<a '/>/'>`, INERT_ANCHOR],
    [`<a href='>'>`, INERT_ANCHOR],
    [`<a href=x'>'>`, INERT_ANCHOR],
    [`<a ===>`, INERT_ANCHOR],
    [`<a ='>'>`, INERT_ANCHOR],
    [`<a >>>`, `<a data-inert="true">&gt;&gt;</a>`],
    [`<p '>'>`, `<p></p>`],
    [`<a '>`, `&lt;a &#39;&gt;`],
    [`<a ">`, `&lt;a &quot;&gt;`],
    [`<a href="https://ok.example/`, `&lt;a href=&quot;https://ok.example/`],
    [`</a '>'>`, ``],
    [`<!-- <a '>'>`, ``],
    [`<![CDATA[ <a '>'>`, ``],
    [`<? <a '`, ``],
    [`<script><a '>'>`, ``],
    [`<style><a '>'></style>ok`, `ok`],
  ])("terminates with safe output for %s", (input, expected) => {
    const start = performance.now();
    expect(sanitizeOk(input)).toBe(expected);
    expect(performance.now() - start).toBeLessThan(MAX_ELAPSED_MS);
  });

  it("still extracts a safe href, including one that follows a stray `>`", () => {
    const link =
      '<a href="https://ok.example/x" rel="noopener noreferrer nofollow" data-inert="true">t</a>';
    expect(sanitizeOk(`<a href="https://ok.example/x">t</a>`)).toBe(link);
    expect(sanitizeOk(`<a class='a>b' HREF = 'https://ok.example/x'>t</a>`)).toBe(link);
    expect(sanitizeOk(`<a '>' href=https://ok.example/x>t</a>`)).toBe(link);
    expect(sanitizeOk(`<a '>' href="javascript:alert(1)">t</a>`)).toBe(
      `<a data-inert="true">t</a>`,
    );
  });

  it.each([
    ["quoted `>` run", `<a '${">".repeat(100_000)}'>`],
    ["`=` run", `<a ${"=".repeat(100_000)}>`],
    ["`/` run", `<a ${"/".repeat(100_000)}>`],
    ["`<` run", "<".repeat(100_000)],
    ["repeated stray-`>` anchors", `<a '>'>`.repeat(5_000)],
    ["repeated unclosed comments", "<!--".repeat(50_000)],
    ["repeated unclosed quotes", `<a '`.repeat(20_000)],
    ["repeated partial entities in href", `<a href="${"&#".repeat(50_000)}">`],
  ])("handles a long %s quickly", (_name, input) => {
    const start = performance.now();
    sanitizeOk(input);
    expect(performance.now() - start).toBeLessThan(MAX_ELAPSED_MS);
  });

  it.each([
    [`<p><b><i></b></p>`, `<p><b><i></i></b></p>`],
    [`<p><b>x</p>y</b>z`, `<p><b>x</b></p>yz`],
    [`<b><p><b>x</b>y</b>z`, `<b><p><b>x</b>y</p></b>z`],
    [`<p></b>x</p></p>y`, `<p>x</p>y`],
    [`<p><i>x`, `<p><i>x</i></p>`],
    [`<svg><script></svg>x`, `x`],
    [`<svg><script></script>x</svg>y`, `y`],
    [`<svg><svg></svg>x</svg>y`, `y`],
    [`<svg></script>x</svg>y`, `y`],
    [`<p><svg></p>x</svg>y`, `<p>y</p>`],
  ])("unwinds mismatched nesting in %s", (input, expected) => {
    expect(sanitizeOk(input)).toBe(expected);
  });

  it("ignores many unmatched closing tags under a deep stack in linear time", () => {
    const n = 80_000;
    const closers = "</b>".repeat(n);

    let start = performance.now();
    expect(sanitizeOk(`${"<svg>".repeat(n)}${closers}`)).toBe("");
    expect(performance.now() - start).toBeLessThan(MAX_ELAPSED_MS);

    start = performance.now();
    // The output is larger than the default cap, so raise it to check the exact result.
    const res = sanitizeHtml(`${"<p>".repeat(n)}${closers}`, { maxOutputBytes: 1024 * 1024 });
    expect(performance.now() - start).toBeLessThan(MAX_ELAPSED_MS);
    // Compare as a boolean so a failure does not print two 560 KB strings.
    expect(res.ok && res.value === "<p>".repeat(n) + "</p>".repeat(n)).toBe(true);
  });

  const htmlishArb = fc
    .array(
      fc.oneof(
        {
          weight: 6,
          arbitrary: fc.constantFrom(
            "<a ", "<a", "</a>", "<", ">", "'", '"', "=", "/", " ", "\t", "\n", "\0",
            "href", "href=", "HREF = ", "https://ok.example/", "https://u:p@bad.example/",
            "javascript:alert(1)", "onclick=", "<p ", "</p>", "<br", "<img src=",
            "<script>", "</script>", "<style>", "</style>", "<svg/", "<!--", "-->",
            "<![CDATA[", "]]>", "<!", "<?", "&", "&#", "&#62;", "&#x3e;", "&quot;", "&lt;",
          ),
        },
        { weight: 1, arbitrary: fc.string({ maxLength: 8 }) },
      ),
      { maxLength: 40 },
    )
    .map((parts) => parts.join(""));

  it("terminates and emits only allowlisted tags for arbitrary HTML-like strings", () => {
    fc.assert(
      fc.property(htmlishArb, (input) => {
        sanitizeOk(input);
      }),
      { numRuns: 3_000 },
    );
  });

  it("terminates and emits only allowlisted tags for arbitrary anchor attributes", () => {
    fc.assert(
      fc.property(htmlishArb, fc.constantFrom("'", '"'), (attrs, quote) => {
        // Whenever this tag is closed, the attribute parser sees a leading quoted `>`.
        sanitizeOk(`<a ${quote}>${quote} ${attrs}>`);
      }),
      { numRuns: 3_000 },
    );
  });
});
