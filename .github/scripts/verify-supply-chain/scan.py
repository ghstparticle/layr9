#!/usr/bin/env python3
"""PR-time supply-chain scan for MultiMail v2 (layr9).

Scans workflow, action, script, package/Bun manifest, and Cloudflare Wrangler
config diffs between --base-ref and --head-ref without executing untrusted PR
code. Designed to run under `python3 -P` (safe sys.path) so PR-dropped modules
cannot shadow stdlib or distro packages.

Exit code semantics:
  0 -- no block-severity findings.
  1 -- at least one block-severity finding (or git/ref failure).
"""

from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys
from pathlib import Path, PurePosixPath
from types import ModuleType


def _load_signals_module() -> ModuleType:
    """Load sibling signals.py explicitly by file path so `python3 -P` works
    without placing the scanner directory onto sys.path."""
    existing = sys.modules.get("signals")
    if existing is not None:
        return existing
    signals_path = Path(__file__).resolve().parent / "signals.py"
    spec = importlib.util.spec_from_file_location("signals", signals_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load signals module from {signals_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["signals"] = module
    spec.loader.exec_module(module)
    return module


signals = _load_signals_module()

REPO_ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# Git plumbing
# ---------------------------------------------------------------------------


def validate_git_ref(ref: str, name: str = "ref") -> str:
    """Reject empty refs, whitespace/control chars, and option-like refs
    starting with '-' to prevent git option injection."""
    if not ref or ref.strip() != ref:
        print(
            f"::error::Invalid git {name}: empty or surrounded by whitespace ({ref!r}).",
            file=sys.stderr,
        )
        raise SystemExit(2)
    if ref.startswith("-"):
        print(
            f"::error::Invalid git {name}: ref must not start with '-' ({ref!r}).",
            file=sys.stderr,
        )
        raise SystemExit(2)
    if any(ch in ref for ch in ("\x00", "\n", "\r")):
        print(
            f"::error::Invalid git {name}: ref contains control characters.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return ref


def run_git(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def resolve_commit(ref: str, name: str = "ref") -> str:
    """Validate and resolve a git ref to a full 40-character commit SHA."""
    validate_git_ref(ref, name)
    result = run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if result.returncode != 0 or not result.stdout.strip():
        print(
            f"::error::Unable to resolve git {name} {ref!r}: {result.stderr.strip()}",
            file=sys.stderr,
        )
        raise SystemExit(result.returncode or 1)
    return result.stdout.strip()


def resolve_merge_base(base_ref: str, head_ref: str) -> str:
    """Resolve the exact merge-base commit SHA between base_ref and head_ref
    so git_show(merge_base) matches three-dot diff semantics even when
    base_ref has advanced since the branch diverged."""
    base_sha = resolve_commit(base_ref, "base-ref")
    head_sha = resolve_commit(head_ref, "head-ref")
    result = run_git(["merge-base", base_sha, head_sha])
    if result.returncode != 0 or not result.stdout.strip():
        print(
            f"::error::Unable to compute git merge-base for {base_ref!r} and {head_ref!r}: "
            f"{result.stderr.strip()}",
            file=sys.stderr,
        )
        raise SystemExit(result.returncode or 1)
    return result.stdout.strip()


def git_show(ref: str, path: str) -> str | None:
    validate_git_ref(ref, "ref")
    result = run_git(["show", f"{ref}:{path}"])
    return result.stdout if result.returncode == 0 else None


def changed_files(merge_base: str, head_sha: str) -> list[tuple[str, str, str, str]]:
    """Return [(status, path, old_mode, new_mode)] for files touched between
    merge_base and head_sha using `--raw --no-renames -z`.

    Passing `--no-renames` closes both rename-into-scope laundering (e.g.
    `docs/n.txt` -> `scripts/n.sh` is scanned as newly added) and
    rename-out-of-scope hiding (e.g. `wrangler.core.toml` -> `config/core.toml`
    surfaces as a Wrangler deletion). Exposing `new_mode` catches newly added
    or type-changed git symlinks (mode `120000`).
    """
    validate_git_ref(merge_base, "merge-base")
    validate_git_ref(head_sha, "head-sha")
    result = run_git(["diff", "--raw", "--no-renames", "-z", f"{merge_base}..{head_sha}"])
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        raise SystemExit(result.returncode)

    fields = result.stdout.split("\0")
    if fields and fields[-1] == "":
        fields.pop()

    entries: list[tuple[str, str, str, str]] = []
    i = 0
    while i < len(fields):
        meta = fields[i]
        i += 1
        if not meta:
            continue
        if i >= len(fields):
            print(
                f"::error::Malformed git diff --raw output: missing path after {meta!r}",
                file=sys.stderr,
            )
            raise SystemExit(1)
        path = fields[i]
        i += 1
        parts = meta.lstrip(":").split()
        if len(parts) < 5:
            print(
                f"::error::Malformed git diff --raw header: {meta!r}",
                file=sys.stderr,
            )
            raise SystemExit(1)
        old_mode, new_mode = parts[0], parts[1]
        status = parts[4][0]
        entries.append((status, path, old_mode, new_mode))
    return entries


# ---------------------------------------------------------------------------
# Path scoping
# ---------------------------------------------------------------------------


def is_scoped(path: str) -> bool:
    return signals.is_scoped_path(path)


# ---------------------------------------------------------------------------
# Annotation emission
# ---------------------------------------------------------------------------


def annotation_escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotation_escape_property(value: str) -> str:
    return (
        annotation_escape_data(value)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def emit_annotation(f: signals.Finding) -> None:
    kind = "error" if f.is_block() else "notice"
    pieces = [f"file={annotation_escape_property(f.path)}"]
    if f.line is not None:
        pieces.append(f"line={f.line}")
    pieces.append(f"title=supply-chain:{annotation_escape_property(f.signal_id)}")
    head = ",".join(pieces)
    body = annotation_escape_data(f"{f.message} | Fix: {f.remediation}")
    print(f"::{kind} {head}::{body}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build_change(
    merge_base: str, head_sha: str, status: str, path: str
) -> signals.FileChange:
    base_content = None if status == "A" else git_show(merge_base, path)
    head_content = None if status == "D" else git_show(head_sha, path)

    if status != "D" and head_content is None:
        print(
            f"::error::Unable to read head content for {path!r} at {head_sha} (status={status}).",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if status != "A" and base_content is None:
        print(
            f"::error::Unable to read base content for {path!r} at {merge_base} (status={status}).",
            file=sys.stderr,
        )
        raise SystemExit(1)

    declared_npm_aliases: frozenset[tuple[str, str]] = frozenset()
    declared_package_specs: frozenset[tuple[str, str]] = frozenset()
    if status != "D" and signals.is_bun_lock(path):
        pkg_json_path = str(PurePosixPath(path).with_name("package.json"))
        pkg_json_content = git_show(head_sha, pkg_json_path)
        declared_npm_aliases = signals.extract_package_json_npm_aliases(pkg_json_content)
        declared_package_specs = signals.extract_package_json_declared_specs(pkg_json_content)

    return signals.FileChange(
        path=path,
        base_content=base_content,
        head_content=head_content,
        declared_npm_aliases=declared_npm_aliases,
        declared_package_specs=declared_package_specs,
    )


def scan(base_ref: str, head_ref: str, strict: bool) -> list[signals.Finding]:
    head_sha = resolve_commit(head_ref, "head-ref")
    merge_base = resolve_merge_base(base_ref, head_ref)
    findings: list[signals.Finding] = []
    for status, path, _old_mode, new_mode in changed_files(merge_base, head_sha):
        if status != "D" and new_mode == "120000":
            findings.append(
                signals.Finding(
                    path=path,
                    line=1,
                    severity="block",
                    signal_id="git_symlink_added",
                    message=(
                        f"PR adds or modifies a git symlink at {path!r} (mode 120000). "
                        "Symlinks can escape path scoping or replace guarded files."
                    ),
                    remediation="Replace the symlink with a regular file.",
                )
            )
            continue

        if status != "D" and signals.is_foreign_or_binary_lockfile(path):
            findings.append(
                signals.Finding(
                    path=path,
                    line=1,
                    severity="block",
                    signal_id="foreign_or_binary_lockfile",
                    message=(
                        f"PR adds or modifies binary or foreign lockfile {path!r}. "
                        "Only the auditable text bun.lock is permitted."
                    ),
                    remediation=(
                        "Remove the binary or foreign lockfile and use frozen text bun.lock."
                    ),
                )
            )
            continue

        if not is_scoped(path):
            continue
        change = build_change(merge_base, head_sha, status, path)
        for finding in signals.run_signals(change):
            if strict and finding.severity == "advise":
                finding = signals.Finding(
                    path=finding.path,
                    line=finding.line,
                    severity="block",
                    signal_id=finding.signal_id + ".strict",
                    message=finding.message + " [strict mode: promoted to block]",
                    remediation=finding.remediation,
                )
            findings.append(finding)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-ref", required=True, help="git ref for the diff base")
    parser.add_argument("--head-ref", default="HEAD", help="git ref for the diff head")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="promote advisory findings to block-severity (off by default)",
    )
    args = parser.parse_args(argv)

    findings = scan(args.base_ref, args.head_ref, args.strict)

    block_count = 0
    for f in findings:
        emit_annotation(f)
        if f.is_block():
            block_count += 1

    if block_count:
        print(
            f"::error::supply-chain scan: {block_count} block-severity finding(s); see annotations above."
        )
        return 1

    advisory_count = sum(1 for f in findings if not f.is_block())
    if advisory_count:
        print(
            f"::notice::supply-chain scan: {advisory_count} advisory finding(s); see annotations."
        )
    else:
        print("supply-chain scan: no findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
