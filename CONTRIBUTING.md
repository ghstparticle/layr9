# Contributing to MultiMail v2

Contributions are welcome. Keep changes focused, preserve the isolate and cryptographic boundaries below, and run every local gate before opening a pull request.

## Prerequisites

- [Bun](https://bun.sh) `1.4.4` (`bun install --frozen-lockfile`)
- Python 3.11+ with `PyYAML` (for running the supply-chain scanner and its unit tests locally)

## Pull Requests

- **PR title (Conventional Commits):** Pull request titles are enforced by [`.github/workflows/verify-supply-chain.yml`](.github/workflows/verify-supply-chain.yml) using Conventional Commits (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `perf`, `build`, `style`, `revert`) with a non-empty subject after the colon (scope is optional, e.g., `fix(security): ...` or `chore: ...`).
- **PR template:** Community PRs must keep and complete [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) — covering Intent, Approach, Scope, Risk, Verification, AI / Automation Disclosure, and the Contribution License Notice. Maintainer-owned PRs (opened by, or explicitly on behalf of, a maintainer with write/admin access) may use a shorter body. Do not treat GitHub's `CONTRIBUTOR` association as exempt; when unsure, keep the full template.
- **Conversation and review resolution:** Every review thread must be resolved and zero active write-access `CHANGES_REQUESTED` reviews may remain before merge, enforced by [`.github/workflows/verify-supply-chain.yml`](.github/workflows/verify-supply-chain.yml) alongside GitHub's native "Require conversation resolution before merging" Ruleset rule. Because GitHub Actions does not trigger on thread-resolution clicks, re-run the failed check in GitHub Actions or toggle a label on the PR if all threads were resolved without pushing a new commit.

## AI / Automation Disclosure

The PR template requires selecting one disclosure option:

- **No AI or automation was used:** the work was authored manually.
- **Human-reviewed:** AI or automation was used, and a human reviewed the work for intent, fit, and obvious issues before submission. This does not imply a maintainer-level code review or line-by-line diff audit.
- **AI-reviewed only:** an AI agent reviewed the work, but no human reviewed it before submission.
- **Fully automated:** generated and submitted without human review for this specific change.

## CODEOWNERS and Supply-Chain Boundaries

[`.github/CODEOWNERS`](.github/CODEOWNERS) requires explicit `@ghstparticle/maintainers` review for changes to security-sensitive trust boundaries:

- `.github/workflows/`, `.github/actions/`, `.github/scripts/`, `scripts/` (CI execution surface)
- `.github/CODEOWNERS` (ownership gate integrity)
- `package.json`, `package-lock.json`, `bun.lock`, `bunfig.toml` (dependency, Bun preload/registry, and install-time execution surface)
- `wrangler*.toml`, `wrangler*.json`, `wrangler*.jsonc` (Cloudflare Worker account, routing, and isolate bindings)

In addition, [`.github/workflows/verify-supply-chain.yml`](.github/workflows/verify-supply-chain.yml) acts as a **defense-in-depth tripwire** backed by GitHub Rulesets and `.github/CODEOWNERS` (not a standalone boundary against edits to workflow files themselves). It checks out the **base branch** (never the PR head) and runs `python3 -P .github/scripts/verify-supply-chain/scan.py` against the PR merge-base diff to catch:

- Newly added or modified git symlinks (mode `120000`) anywhere in the diff, and tampering with or neutering the supply-chain gate itself
- Malformed or non-mapping workflow / composite action YAML (fail-closed)
- Unpinned third-party GitHub Actions, `action.yml`/`action.yaml` anywhere in the repo, reusable workflows, job `container:` / `services:` images, or Docker action images (anything other than a 40-character commit SHA, local `./` action, or `@sha256:...` digest)
- Unsafe `pull_request_target` or `workflow_run` jobs referencing PR/workflow head refs anywhere in the job (`env:`, `with:`, `run:`) or checking out anything other than an allowlisted base literal
- Overly broad workflow permissions (`permissions: write-all` or `id-token: write`)
- `curl`/`wget` piped to a shell/interpreter (including `sudo` flags, multi-line pipes, `tee >(bash)`, and download-then-execute) or base64-decoded execution in workflows, composite actions, or repository scripts
- `package.json` lifecycle hooks (`preinstall`, `install`, `postinstall`, `prepare`, etc.), Bun `trustedDependencies`, unpinned git/URL/`git@`/`ssh://`/`gist:`/`file:` deps (including `workspaces.catalog`), and `bunfig.toml` `preload` or registry overrides
- Allowlist-enforced `wrangler*.{toml,json,jsonc}` diffs: hard-blocks committed `account_id`, missing/non-false `workers_dev` or `preview_urls`, `[build]` commands, deleted Wrangler configs, security-critical `[vars]` (`TRUSTED_OWNER_ROOTS`, `TRUSTED_DELEGATION_ROOTS`, `TRUSTED_SERVICE_DIDS`, `ALLOWED_MAILBOXES`, `DIRECTORY_URL`), `mmv2-ingress` boundary/identity changes, and high-risk settings (`tail_consumers`, `streaming_tail_consumers`, `logpush`, `unsafe`, `compatibility_flags`); surfaces other non-allowlisted Wrangler changes as advisory findings (`--strict` promotes them to block) requiring CODEOWNERS review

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

When modifying workflows, actions, scripts, package/Bun manifests, or Wrangler configs, also run the supply-chain, workflow-lint, and secret-scanning checks locally:

```bash
python3 -P .github/scripts/verify-supply-chain/scan_test.py -v
python3 -P .github/scripts/verify-supply-chain/scan.py --base-ref origin/main
actionlint
gitleaks git --no-banner
```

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
