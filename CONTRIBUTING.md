# Contributing to MultiMail v2

Contributions are welcome. Keep changes focused, preserve the isolate and cryptographic boundaries below, and run every local gate before opening a pull request.

## Prerequisites

- [Bun](https://bun.sh) `1.4.4` (`bun install --frozen-lockfile`)

## Required verification gates

Every pull request must pass all TypeScript, vector, boundary, and real-`workerd` gates with exit code `0`:

```bash
bun run typecheck           # strict tsc --noEmit
bun run lint                # eslint src test scripts
bun run boundaries          # depcruise isolate and module boundary check
bun run check:forbidden     # bans forbidden patterns, noble-in-src, eslint-disable
bun run check:vectors       # layr0-core golden-vector SHA-256 lock
bun run test:canary         # native workerd ML-DSA-65 WebCrypto canary
bun run test                # full workerd + script CLI test suite
```

`bun run check:all` runs `typecheck`, `lint`, `boundaries`, `check:forbidden`, `check:vectors`, and `test` in sequence.

## Invariants to preserve

- **Worker isolation:** `mmv2-ingress` must have zero Worker secrets, zero signing keys, zero `send_email` bindings, and zero HTTP routes. `mmv2-core` must never import `src/mime/**` or `src/ingress/**`.
- **Native PQ crypto only in `src/`:** Do not import `@noble/post-quantum` or third-party crypto packages inside `src/`. Keep `@noble/post-quantum` strictly in test oracles and offline scripts.
- **Type safety and sealing:** Do not introduce `any`, non-null assertions (`!`), `as` casts outside `src/shared/brand.ts` and `src/shared/sealer.ts`, or inline `eslint-disable` directives.
- **SendGate table sync:** Any change to `src/policy/authorize.ts` must update the expected 96-row decision table in [`test/core/send-gate-table.json`](test/core/send-gate-table.json) by hand, from the intended policy. Never regenerate it from the implementation.
- **No secrets or real IDs:** Never commit Cloudflare API tokens, account or zone IDs, real D1 `database_id` UUIDs, `SERVICE_MLDSA_SEED`, `APPROVAL_HMAC_SECRET`, or `did:webvh` update keys.

## Security issues

Do not open a public issue or pull request for a security vulnerability. Report it privately following [SECURITY.md](SECURITY.md).

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, is dual-licensed under `MIT OR Apache-2.0` (see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)), without any additional terms or conditions.
