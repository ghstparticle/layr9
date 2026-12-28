<!--
Maintainer-owned PRs may use a shorter body. Community PRs must keep these sections.
Write for reviewers: explain why this change is right, not every line that changed.
-->

## Intent

<!-- What problem does this solve? Link the issue if one exists. -->

Issue:

<!-- Use Closes/Fixes only when this PR fully resolves the issue. Use Refs or N/A otherwise. -->

## Approach

<!-- Explain the fix shape or design choice. Avoid a file-by-file change list. -->

## Scope

Primary area:

<!-- e.g., mmv2-ingress, mmv2-core, src/proof, src/mime, src/policy, scripts/, .github/, docs/ -->

Why this belongs in this repo:

## Risk

<!-- What could this break or weaken? Call out impact on any of the following if relevant:
- X-MM-Proof v4 cryptography, canonicalization, or replay protection
- ML-DSA-65 verification or native workerd WebCrypto behavior
- did:webvh resolution, UCAN delegation, or owner approval verification
- Cloudflare Worker isolate boundaries (mmv2-ingress zero-secrets/zero-send/zero-routes vs mmv2-core)
- Inbound/outbound email or MIME parsing, sanitization, and size/CPU bounds
- SendGate policy table (src/policy/authorize.ts / test/core/send-gate-table.json)
- CI workflows, dependency supply chain, or wrangler.*.toml bindings/routes
-->

N/A

## Verification

<!-- List exact commands actually run. Say "Not run" with a reason if any command was skipped. -->

```bash
# Example:
# bun run check:all
# bun run test:canary
```

- [ ] Ran `bun run check:all` (or explained above why any gate was skipped)
- [ ] Preserved Cloudflare Worker isolate boundaries (`mmv2-ingress` has zero secrets, zero signing keys, zero `send_email`, zero HTTP routes; `mmv2-core` does not import `src/mime/**` or `src/ingress/**`)
- [ ] Confirmed zero committed secrets, API tokens, real account/zone/D1 IDs, or private keys
- [ ] If modifying `src/policy/authorize.ts`: updated `test/core/send-gate-table.json` by hand from intended policy (not generated from code), or N/A

## AI / Automation Disclosure

- [ ] No AI or automation was used
- [ ] Human-reviewed: AI or automation was used, and a human reviewed the work for intent, fit, and obvious issues before submission
- [ ] AI-reviewed only: an AI agent reviewed the work, but no human reviewed it before submission
- [ ] Fully automated: generated and submitted without human review for this specific change

## Contribution License Notice

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, is dual-licensed under `MIT OR Apache-2.0` (see [LICENSE-MIT](../LICENSE-MIT) and [LICENSE-APACHE](../LICENSE-APACHE)), without any additional terms or conditions.
