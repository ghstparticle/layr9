"""Signal catalog for the MultiMail v2 (layr9) supply-chain scan.

Covers eight diff-aware, structural supply-chain checks:
  0. workflow_yaml_invalid             -- fail-closed guard for malformed or
                                          non-mapping workflow / action YAML.
  1. scanner_gate_integrity            -- flags tampering with or neutering of
                                          verify-supply-chain.yml or scanner
                                          scripts, and blocks module shadowing.
  2. unpinned_github_action            -- remote GitHub Actions, action.yml /
                                          action.yaml anywhere in the repo,
                                          reusable workflows, job container: /
                                          services: images, and Docker action
                                          images not pinned to a 40-char SHA or
                                          @sha256 digest.
  3. workflow_trust_pr_head_checkout   -- inverted rule for pull_request_target
                                          and workflow_run: blocks any PR/run
                                          head reference anywhere in the job
                                          (including env: and run:) and blocks
                                          any non-allowlisted checkout ref/repo.
  4. workflow_overly_broad_permissions -- permissions: write-all or id-token: write
                                          outside the publishing allowlist.
  5. remote_exec_or_obfuscated_shell   -- curl/wget piped to shell (including
                                          sudo flags, multi-line pipes, tee >(),
                                          quoted URLs, download-then-exec) or
                                          base64-decoded exec.
  6. package_json_bunfig_npmrc_lock    -- npm/bun lifecycle hooks, Bun
                                          trustedDependencies, unpinned git/url/
                                          git@/ssh:// /gist:/file: deps (including
                                          workspaces.catalog), bunfig.toml
                                          preload/registry overrides, .npmrc
                                          registry/auth/TLS keys, and bun.lock
                                          non-default URLs or same-version
                                          integrity hash swaps.
  7. wrangler_config_allowlist         -- allowlist-based Wrangler config guard
                                          (only $schema and compatibility_date
                                          pass silently; hard-blocks critical
                                          exposures/secrets/ingress/build/delete
                                          and emits advise for other keys).
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

import yaml


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    path: str
    line: int | None
    severity: str  # "block" | "advise"
    signal_id: str
    message: str
    remediation: str

    def is_block(self) -> bool:
        return self.severity == "block"


@dataclass(frozen=True)
class FileChange:
    path: str
    base_content: str | None
    head_content: str | None
    declared_npm_aliases: frozenset[tuple[str, str]] = frozenset()
    declared_package_specs: frozenset[tuple[str, str]] = frozenset()


# ---------------------------------------------------------------------------
# Path-scope helpers
# ---------------------------------------------------------------------------

GATE_WORKFLOW_PATH = ".github/workflows/verify-supply-chain.yml"
SCANNER_DIR_PREFIX = ".github/scripts/verify-supply-chain/"
CANONICAL_SCANNER_FILES = frozenset(
    {
        ".github/scripts/verify-supply-chain/scan.py",
        ".github/scripts/verify-supply-chain/signals.py",
        ".github/scripts/verify-supply-chain/scan_test.py",
    }
)

# Empty allowlist -- this repository has no OIDC publishing workflows.
ID_TOKEN_ALLOWLIST: set[str] = set()

_JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"})
_NON_SHELL_SCRIPT_EXTENSIONS = _JS_EXTENSIONS | frozenset(
    {".py", ".rb", ".pl", ".php", ".go", ".rs", ".json", ".jsonc", ".toml", ".md"}
)


def is_workflow(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return (
        len(parts) >= 3
        and parts[0] == ".github"
        and parts[1] == "workflows"
        and path.endswith((".yml", ".yaml"))
    )


def is_composite_action(path: str) -> bool:
    """Scope action.yml / action.yaml anywhere in the repository so local
    `uses: ./path` actions outside `.github/actions/` cannot bypass checks."""
    return PurePosixPath(path).name in ("action.yml", "action.yaml")


def is_script(path: str) -> bool:
    parts = PurePosixPath(path).parts
    if len(parts) >= 2 and parts[0] == "scripts":
        return True
    if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "scripts":
        return True
    if (
        len(parts) >= 3
        and parts[0] == ".github"
        and parts[1] == "actions"
        and not is_composite_action(path)
    ):
        return True
    return False


def is_package_json(path: str) -> bool:
    return PurePosixPath(path).name == "package.json"


def is_bunfig(path: str) -> bool:
    return PurePosixPath(path).name == "bunfig.toml"


def is_npmrc(path: str) -> bool:
    return PurePosixPath(path).name == ".npmrc"


def is_bun_lock(path: str) -> bool:
    return PurePosixPath(path).name == "bun.lock"


_FOREIGN_OR_BINARY_LOCKFILES = frozenset(
    {"bun.lockb", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
)


def is_foreign_or_binary_lockfile(path: str) -> bool:
    return PurePosixPath(path).name in _FOREIGN_OR_BINARY_LOCKFILES


def is_wrangler_config(path: str) -> bool:
    name = PurePosixPath(path).name
    return name.startswith("wrangler") and name.endswith((".toml", ".json", ".jsonc"))


def is_scoped_path(path: str) -> bool:
    return (
        is_workflow(path)
        or is_composite_action(path)
        or is_script(path)
        or is_package_json(path)
        or is_bunfig(path)
        or is_npmrc(path)
        or is_bun_lock(path)
        or is_foreign_or_binary_lockfile(path)
        or is_wrangler_config(path)
    )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _find_line_in(content: str | None, needle: str) -> int | None:
    if not content or not needle:
        return None
    lower_needle = needle.lower()
    for idx, line in enumerate(content.splitlines(), start=1):
        if needle in line or lower_needle in line.lower():
            return idx
    return None


def _parse_yaml_strict(
    content: str | None,
) -> tuple[dict[str, Any] | None, str | None, int | None]:
    """Parse a workflow or composite action YAML strictly.

    Returns (parsed_mapping, error_message, error_line).
    When content is None, returns (None, None, None).
    When content is malformed, empty, or not a YAML mapping, returns
    (None, error_message, line_or_1) so callers can fail closed.
    """
    if content is None:
        return None, None, None
    try:
        parsed = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = (mark.line + 1) if mark is not None else 1
        return None, str(exc), line
    except (TypeError, ValueError) as exc:
        return None, str(exc), 1
    if not isinstance(parsed, dict):
        return None, "top-level YAML document must be a mapping", 1
    return parsed, None, None


def _parse_workflow(content: str | None) -> dict[str, Any] | None:
    parsed, _err, _line = _parse_yaml_strict(content)
    return parsed


def _workflow_on(parsed: Any) -> Any:
    """Extract workflow `on:` section, handling YAML 1.1 boolean key True."""
    if not isinstance(parsed, dict):
        return None
    if "on" in parsed:
        return parsed["on"]
    if True in parsed:
        return parsed[True]
    return None


def _is_comment_line(stripped: str, *, is_js_like: bool) -> bool:
    if is_js_like:
        return stripped.startswith("//")
    return stripped.startswith("#")


def _collapse_continuations(
    text: str, *, is_js_like: bool = False
) -> list[tuple[int, str]]:
    """Collapse backslash-newline continuations and trailing pipe/boolean
    operators (`|`, `&&`, `||`) into logical lines while retaining the starting
    1-indexed line number of each logical line."""
    raw_lines = text.splitlines()
    logical: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line = 1
    for idx, line in enumerate(raw_lines, start=1):
        if not buf:
            start_line = idx
        stripped = line.strip()
        rstripped = line.rstrip()
        if not _is_comment_line(stripped, is_js_like=is_js_like):
            if rstripped.endswith("\\"):
                buf.append(rstripped[:-1] + " ")
                continue
            if not is_js_like and (
                rstripped.endswith("|")
                or rstripped.endswith("|&")
                or rstripped.endswith("&&")
                or rstripped.endswith("||")
            ):
                buf.append(rstripped + " ")
                continue
        buf.append(line)
        logical.append((start_line, "".join(buf)))
        buf = []
    if buf:
        logical.append((start_line, "".join(buf)))
    return logical


def _walk_strings(node: Any) -> list[str]:
    """Recursively collect all string values inside a parsed YAML/JSON tree."""
    out: list[str] = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, list):
        for item in node:
            out.extend(_walk_strings(item))
    elif isinstance(node, dict):
        for val in node.values():
            out.extend(_walk_strings(val))
    return out


# ---------------------------------------------------------------------------
# 0. Fail-closed YAML validity for workflows and composite actions
# ---------------------------------------------------------------------------


def signal_workflow_yaml_valid(change: FileChange) -> list[Finding]:
    """Fail closed when a workflow or composite action YAML cannot be parsed
    as a valid YAML mapping (prevents malformed YAML from bypassing signals)."""
    if not (is_workflow(change.path) or is_composite_action(change.path)):
        return []
    if change.head_content is None:
        return []

    _parsed, err, line = _parse_yaml_strict(change.head_content)
    if err is None:
        return []

    kind = "Composite action" if is_composite_action(change.path) else "Workflow"
    return [
        Finding(
            path=change.path,
            line=line,
            severity="block",
            signal_id="workflow_yaml_invalid",
            message=f"{kind} YAML failed to parse: {err}",
            remediation=(
                "Fix the YAML syntax or structure error so the file parses cleanly "
                "as a YAML mapping."
            ),
        )
    ]


# ---------------------------------------------------------------------------
# 1. Supply-chain gate & scanner self-integrity
# ---------------------------------------------------------------------------

_SHADOW_MODULE_NAMES = frozenset(sys.stdlib_module_names) | frozenset({"yaml", "tomllib"})


def signal_scanner_gate_integrity(change: FileChange) -> list[Finding]:
    """Protect verify-supply-chain.yml and .github/scripts/verify-supply-chain/
    from silent neutering, deletion, emptying, or stdlib/PyYAML module shadowing.

    Blocks neutering/shadowing unconditionally; emits an advisory notice
    (promoted to block under --strict) on non-bootstrap modifications so
    maintainers see a loud cue alongside CODEOWNERS review."""
    path = change.path
    if path == GATE_WORKFLOW_PATH:
        if change.head_content is None:
            return [
                Finding(
                    path=path,
                    line=1,
                    severity="block",
                    signal_id="supply_chain_gate_tampered",
                    message="PR deletes .github/workflows/verify-supply-chain.yml.",
                    remediation="Do not delete the supply-chain verification workflow.",
                )
            ]
        parsed = _parse_workflow(change.head_content)
        run_blocks = _extract_run_blocks(parsed, composite=False)
        invokes_scanner = any(
            ".github/scripts/verify-supply-chain/scan.py" in block
            and "--base-ref" in block
            and "--head-ref" in block
            for block in run_blocks
        )
        if not invokes_scanner:
            return [
                Finding(
                    path=path,
                    line=1,
                    severity="block",
                    signal_id="supply_chain_gate_tampered",
                    message=(
                        "verify-supply-chain.yml no longer invokes "
                        ".github/scripts/verify-supply-chain/scan.py with --base-ref "
                        "and --head-ref."
                    ),
                    remediation=(
                        "Restore the scan.py invocation in verify-supply-chain.yml."
                    ),
                )
            ]
        if change.base_content is not None:
            return [
                Finding(
                    path=path,
                    line=1,
                    severity="advise",
                    signal_id="supply_chain_gate_modified",
                    message=(
                        "PR modifies .github/workflows/verify-supply-chain.yml; "
                        "requires explicit @ghstparticle/maintainers review."
                    ),
                    remediation=(
                        "Verify workflow changes preserve base-branch checkout, "
                        "`python3 -P`, deletion/type-change guards, and scan.py execution."
                    ),
                )
            ]
        return []

    if path.startswith(SCANNER_DIR_PREFIX):
        p = PurePosixPath(path)
        if change.head_content is not None and p.suffix == ".py" and p.stem in _SHADOW_MODULE_NAMES:
            return [
                Finding(
                    path=path,
                    line=1,
                    severity="block",
                    signal_id="supply_chain_module_shadowing",
                    message=(
                        f"File {path!r} shadows Python stdlib or PyYAML module {p.stem!r}."
                    ),
                    remediation="Remove the shadowing module from the scanner directory.",
                )
            ]

        if path in (
            ".github/scripts/verify-supply-chain/scan.py",
            ".github/scripts/verify-supply-chain/signals.py",
        ):
            if change.head_content is None:
                return [
                    Finding(
                        path=path,
                        line=1,
                        severity="block",
                        signal_id="supply_chain_scanner_tampered",
                        message=f"PR deletes required scanner file {path!r}.",
                        remediation="Do not delete supply-chain scanner files.",
                    )
                ]
            expected_symbol = "def main(" if path.endswith("scan.py") else "def run_signals("
            if expected_symbol not in change.head_content:
                return [
                    Finding(
                        path=path,
                        line=1,
                        severity="block",
                        signal_id="supply_chain_scanner_tampered",
                        message=(
                            f"Scanner file {path!r} was emptied or stripped of "
                            f"{expected_symbol!r}."
                        ),
                        remediation="Restore the scanner entrypoint.",
                    )
                ]

        if change.base_content is not None or path not in CANONICAL_SCANNER_FILES:
            return [
                Finding(
                    path=path,
                    line=1,
                    severity="advise",
                    signal_id="supply_chain_gate_modified",
                    message=(
                        f"PR modifies or adds supply-chain scanner file {path!r}; "
                        "requires explicit @ghstparticle/maintainers review."
                    ),
                    remediation=(
                        "Confirm scanner changes do not weaken existing checks and "
                        "that all scanner unit tests pass."
                    ),
                )
            ]
    return []


# ---------------------------------------------------------------------------
# 2. Unpinned third-party GitHub Actions, local actions, & container images
# ---------------------------------------------------------------------------

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DOCKER_DIGEST_RE = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-fA-F]{64}$")
_CONTAINER_DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-fA-F]{64}$")


def _is_pinned_action_ref(uses: str) -> bool:
    value = uses.strip()
    if value.startswith("./"):
        return True
    if value.startswith("docker://"):
        return bool(_DOCKER_DIGEST_RE.match(value))
    if "@" not in value:
        return False
    target, ref = value.rsplit("@", 1)
    if "/" not in target:
        return False
    return bool(_SHA40_RE.match(ref))


def _is_pinned_container_image(image: str) -> bool:
    value = image.strip()
    if value.startswith("docker://"):
        return bool(_DOCKER_DIGEST_RE.match(value))
    return bool(_CONTAINER_DIGEST_RE.match(value))


def _is_local_dockerfile(image: str) -> bool:
    value = image.strip()
    if value.startswith("docker://") or "/" in value.removeprefix("./"):
        return value.startswith("./") and PurePosixPath(value).name.lower().startswith(
            "dockerfile"
        )
    return value.lower().startswith("dockerfile")


def _walk_unpinned_refs(parsed: Any, *, composite: bool = False) -> list[str]:
    if not isinstance(parsed, dict):
        return []
    unpinned: list[str] = []
    if composite:
        runs = parsed.get("runs")
        if isinstance(runs, dict):
            image = runs.get("image")
            if isinstance(image, str):
                img = image.strip()
                if img.startswith("docker://"):
                    if not _is_pinned_action_ref(img):
                        unpinned.append(img)
                elif runs.get("using") == "docker" and not _is_local_dockerfile(img):
                    if not _is_pinned_container_image(img):
                        unpinned.append(img)
            steps = runs.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if isinstance(step, dict) and isinstance(step.get("uses"), str):
                        ref = step["uses"].strip()
                        if not _is_pinned_action_ref(ref):
                            unpinned.append(ref)
        return unpinned

    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict):
        return []
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        job_uses = job.get("uses")
        if isinstance(job_uses, str) and not _is_pinned_action_ref(job_uses):
            unpinned.append(job_uses.strip())

        container = job.get("container")
        if isinstance(container, str):
            if not _is_pinned_container_image(container):
                unpinned.append(container.strip())
        elif isinstance(container, dict) and isinstance(container.get("image"), str):
            if not _is_pinned_container_image(container["image"]):
                unpinned.append(container["image"].strip())

        services = job.get("services")
        if isinstance(services, dict):
            for svc in services.values():
                if isinstance(svc, dict) and isinstance(svc.get("image"), str):
                    if not _is_pinned_container_image(svc["image"]):
                        unpinned.append(svc["image"].strip())

        steps = job.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, dict) and isinstance(step.get("uses"), str):
                    ref = step["uses"].strip()
                    if not _is_pinned_action_ref(ref):
                        unpinned.append(ref)
    return unpinned


def signal_unpinned_actions(change: FileChange) -> list[Finding]:
    """Block any newly introduced GitHub Action, composite/Docker action,
    reusable workflow, or job container/service image that is not pinned to a
    full 40-character commit SHA (or @sha256 digest for container images)."""
    composite = is_composite_action(change.path)
    if not (is_workflow(change.path) or composite) or change.head_content is None:
        return []

    head = _parse_workflow(change.head_content)
    head_unpinned = _walk_unpinned_refs(head, composite=composite)
    if not head_unpinned:
        return []

    base = _parse_workflow(change.base_content)
    base_unpinned = set(_walk_unpinned_refs(base, composite=composite))

    seen: set[str] = set()
    findings: list[Finding] = []
    for ref in head_unpinned:
        if ref in base_unpinned or ref in seen:
            continue
        seen.add(ref)
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, ref),
                severity="block",
                signal_id="unpinned_github_action",
                message=(
                    f"Action, reusable workflow, or container image {ref!r} is not "
                    "pinned to a 40-character commit SHA or @sha256 digest."
                ),
                remediation=(
                    "Pin actions/reusable workflows to a full 40-character commit SHA "
                    "(e.g. `owner/action@<40-hex-sha> # v1.2.3`) and pin container "
                    "images to `@sha256:<64-hex-digest>`."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 3. Inverted pull_request_target & workflow_run trust rule
# ---------------------------------------------------------------------------

_BRACKET_PROP_RE = re.compile(r"\[\s*['\"]([A-Za-z0-9_.-]+)['\"]\s*\]")

_PR_TARGET_FORBIDDEN_RE = re.compile(
    r"\bpull_request\s*\.\s*head\b"
    r"|\bmerge_commit_sha\b"
    r"|\bhead_ref\b"
    r"|(?:^|[\s:'\"/=])(?:refs/)?pull/[^\n'\"`]*?/(?:head|merge)\b"
    r"|\bgh\s+pr\s+checkout\b",
    re.IGNORECASE,
)

_WORKFLOW_RUN_FORBIDDEN_RE = re.compile(
    r"\bworkflow_run\s*\.\s*head_(?:sha|branch|repository)\b"
    r"|(?:^|[\s:'\"/=])(?:refs/)?pull/[^\n'\"`]*?/(?:head|merge)\b"
    r"|\bgh\s+pr\s+checkout\b",
    re.IGNORECASE,
)


def _normalize_privileged_text(text: str) -> str:
    """Normalize GitHub Actions bracket notation (`['name']` / `["name"]` ->
    `.name`) and strip quotes so quoted path segments like `pull/"$N"/head`
    and nested bracket expressions like `github['event']['pull_request']['head']`
    cannot evade matching."""
    dotted = _BRACKET_PROP_RE.sub(r".\1", text)
    return dotted.replace('"', "").replace("'", "")

_SAFE_PR_TARGET_REF_RE = re.compile(
    r"^(?:"
    r"\$\{\{\s*(?:github\.base_ref|github\.event\.pull_request\.base\.(?:sha|ref)|github\.event\.repository\.default_branch)\s*\}\}"
    r"|(?:refs/heads/)?(?:main|master)"
    r")$",
    re.IGNORECASE,
)

_SAFE_WORKFLOW_RUN_REF_RE = re.compile(
    r"^(?:"
    r"\$\{\{\s*(?:github\.ref|github\.event\.repository\.default_branch)\s*\}\}"
    r"|(?:refs/heads/)?(?:main|master)"
    r")$",
    re.IGNORECASE,
)

_SAFE_REPO_LITERAL_RE = re.compile(r"^\$\{\{\s*github\.repository\s*\}\}$", re.IGNORECASE)


def _workflow_triggers(on_node: Any) -> set[str]:
    if on_node is None:
        return set()
    if isinstance(on_node, str):
        return {on_node.strip()}
    if isinstance(on_node, list):
        return {item.strip() for item in on_node if isinstance(item, str)}
    if isinstance(on_node, dict):
        return {str(k).strip() for k in on_node.keys()}
    return set()


def _collect_privileged_trust_violations(
    parsed: Any, *, trigger: str
) -> list[str]:
    """Inverted allowlist scan for `pull_request_target` or `workflow_run`:
    1. Any string anywhere in top-level `env:` or `jobs:` (including job/step
       `env:`, `with:`, `run:`) matching forbidden PR/workflow-run head patterns.
    2. Any `actions/checkout` step (case-insensitive) whose `with.ref` or
       `with.repository` is not an allowlisted base literal."""
    if not isinstance(parsed, dict):
        return []

    pattern = (
        _PR_TARGET_FORBIDDEN_RE if trigger == "pull_request_target" else _WORKFLOW_RUN_FORBIDDEN_RE
    )
    safe_ref_re = (
        _SAFE_PR_TARGET_REF_RE if trigger == "pull_request_target" else _SAFE_WORKFLOW_RUN_REF_RE
    )

    violations: list[str] = []

    # Scan all strings across top-level env and jobs (collapsing shell continuations)
    for section in (parsed.get("env"), parsed.get("jobs")):
        for text in _walk_strings(section):
            for _line_no, logical in _collapse_continuations(text):
                stripped = logical.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                normalized = _normalize_privileged_text(stripped)
                m = pattern.search(normalized)
                if m:
                    violations.append(f"{trigger}:ref:{m.group(0).strip()}")

    # Allowlist check on every actions/checkout step (case-insensitive)
    jobs = parsed.get("jobs")
    if isinstance(jobs, dict):
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            steps = job.get("steps")
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if not isinstance(uses, str) or not uses.strip().lower().startswith(
                    "actions/checkout"
                ):
                    continue
                with_block = step.get("with")
                if not isinstance(with_block, dict):
                    continue
                ref = with_block.get("ref")
                if ref is not None:
                    ref_str = str(ref).strip()
                    if ref_str and not safe_ref_re.match(ref_str):
                        violations.append(f"{trigger}:checkout-ref:{ref_str}")
                repo = with_block.get("repository")
                if repo is not None:
                    repo_str = str(repo).strip()
                    if repo_str and not _SAFE_REPO_LITERAL_RE.match(repo_str):
                        violations.append(f"{trigger}:checkout-repo:{repo_str}")

    return violations


def signal_workflow_trust(change: FileChange) -> list[Finding]:
    """Inverted trust rule for `pull_request_target` and `workflow_run`:
    block any mention of PR/workflow-run head refs anywhere in the workflow's
    env or jobs, and block any actions/checkout `ref:` or `repository:` that
    is not a known-safe base literal."""
    if not is_workflow(change.path) or change.head_content is None:
        return []

    head = _parse_workflow(change.head_content)
    head_triggers = _workflow_triggers(_workflow_on(head))
    privileged = sorted(head_triggers & {"pull_request_target", "workflow_run"})
    if not privileged:
        return []

    base = _parse_workflow(change.base_content)
    base_triggers = _workflow_triggers(_workflow_on(base)) if base is not None else set()

    findings: list[Finding] = []
    seen: set[str] = set()
    for trigger in privileged:
        head_violations = _collect_privileged_trust_violations(head, trigger=trigger)
        if not head_violations:
            continue
        base_violations = (
            set(_collect_privileged_trust_violations(base, trigger=trigger))
            if trigger in base_triggers
            else set()
        )
        for v in head_violations:
            if v in base_violations or v in seen:
                continue
            seen.add(v)
            detail = v.split(":", 2)[2]
            line = _find_line_in(change.head_content, detail) or _find_line_in(
                change.head_content, detail.split()[0] if detail.split() else trigger
            )
            findings.append(
                Finding(
                    path=change.path,
                    line=line,
                    severity="block",
                    signal_id="workflow_trust_pr_head_checkout",
                    message=(
                        f"{trigger} workflow references or checks out untrusted "
                        f"head content ({v!r}). Untrusted code must never execute "
                        "under privileged base-repo context."
                    ),
                    remediation=(
                        "Use `pull_request` instead, or remove all PR/workflow-run "
                        "head references from env/with/run and restrict "
                        "actions/checkout ref/repository to safe base literals."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 4. Overly broad workflow permissions (write-all / id-token: write)
# ---------------------------------------------------------------------------


def _walk_permission_grants(parsed: Any) -> set[str]:
    grants: set[str] = set()
    if not isinstance(parsed, dict):
        return grants

    def inspect_perm(perm: Any) -> None:
        if isinstance(perm, str) and perm.strip() == "write-all":
            grants.add("write-all")
        elif isinstance(perm, dict):
            id_token = perm.get("id-token")
            if isinstance(id_token, str) and id_token.strip() == "write":
                grants.add("id-token:write")

    inspect_perm(parsed.get("permissions"))
    jobs = parsed.get("jobs")
    if isinstance(jobs, dict):
        for job in jobs.values():
            if isinstance(job, dict):
                inspect_perm(job.get("permissions"))
    return grants


def signal_overly_broad_permissions(change: FileChange) -> list[Finding]:
    """Block newly introduced `permissions: write-all` or `id-token: write`
    grants at workflow or job level."""
    if not is_workflow(change.path) or change.head_content is None:
        return []

    head_grants = _walk_permission_grants(_parse_workflow(change.head_content))
    if not head_grants:
        return []

    base_grants = _walk_permission_grants(_parse_workflow(change.base_content))
    new_grants = head_grants - base_grants
    if not new_grants:
        return []

    findings: list[Finding] = []
    if "write-all" in new_grants:
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, "write-all"),
                severity="block",
                signal_id="workflow_overly_broad_permissions",
                message=(
                    "Workflow grants `permissions: write-all`, giving every step "
                    "broad write and OIDC privileges."
                ),
                remediation=(
                    "Declare least-privilege explicit permissions (e.g. "
                    "`contents: read` or `pull-requests: read`)."
                ),
            )
        )
    if "id-token:write" in new_grants and change.path not in ID_TOKEN_ALLOWLIST:
        findings.append(
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, "id-token"),
                severity="block",
                signal_id="id_token_outside_allowlist",
                message=(
                    "Workflow grants `id-token: write` outside the publishing "
                    "allowlist (currently empty)."
                ),
                remediation=(
                    "Remove `id-token: write`. If an OIDC publishing workflow is "
                    "introduced intentionally, add it to ID_TOKEN_ALLOWLIST in "
                    "signals.py under maintainer review."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 5. curl/wget piped to shell or base64-decoded exec
# ---------------------------------------------------------------------------

_INTERPRETER_RE = re.compile(
    r"^(?:(?:/[A-Za-z0-9_.+-]+)+/)?"
    r"(?:sh|bash|zsh|dash|ksh|ash|python(?:[23](?:\.\d+)?)?|perl|ruby|node|bun|eval)$"
)

_CURL_WGET_CMD_RE = re.compile(r"^(?:(?:/[A-Za-z0-9_.+-]+)+/)?(?:curl|wget)$")

_SHELL_PREFIX_KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "while", "until", "do", "!", "{"}
)

_SUDO_LONG_VALUE_FLAGS = frozenset(
    {
        "--user",
        "--group",
        "--close-from",
        "--chdir",
        "--host",
        "--prompt",
        "--role",
        "--type",
        "--command-timeout",
        "--other-user",
        "--chroot",
    }
)

_SUDO_SHORT_VALUE_CHARS = frozenset({"u", "g", "C", "D", "h", "p", "r", "t", "T", "U", "R"})

_ENV_VALUE_FLAGS = frozenset({"-u", "-C", "--unset", "--chdir"})

_TIMEOUT_VALUE_FLAGS = frozenset({"-k", "-s", "--kill-after", "--signal"})

_PIPE_READER_CMDS = frozenset(
    {"cat", "head", "tail", "tee", "dd", "tr", "sed", "awk", "tac", "nl"}
)

_CURL_OTHER_SHORT_VALUE_CHARS = frozenset(
    {"A", "b", "c", "d", "D", "e", "E", "F", "H", "K", "m", "r", "T", "u", "U", "w", "x", "X", "z"}
)

_WGET_OTHER_SHORT_VALUE_CHARS = frozenset(
    {"a", "B", "e", "i", "o", "P", "Q", "t", "T", "U", "w"}
)

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_PROC_SUB_EXEC_RE = re.compile(r">\s*\(([^)\n]+)\)")

_CURL_NON_PIPE_PATTERNS = (
    # bash <(curl ...) or bash < <(curl ...)
    re.compile(r"\b(?:sh|bash|zsh|dash|ksh|ash|source|\.)\s+(?:<\s*)?<\(\s*(?:curl|wget)\b"),
    # eval "$(curl ...)", eval `curl ...`, sh -c "$(curl ...)", bash <<< "$(curl ...)"
    re.compile(
        r"\b(?:eval|(?:sh|bash|zsh|dash)\s+(?:-[a-z]*c|<<<))\s+[\"']?(?:\$\(\s*|`\s*)(?:curl|wget)\b"
    ),
)

_BASE64_DECODE_STAGE_RE = re.compile(
    r"\b(?:base64|openssl\s+(?:enc\s+)?base64)\b[^|;\n()]*(?:-d|-D|--decode)\b"
)

_BASE64_SHELL_WRAPPER_RE = re.compile(
    r"\b(?:(?:eval|(?:sh|bash|zsh|dash)\s+(?:-[a-z]*c|<<<))\s+[\"']?(?:\$\(|`)"
    r"|(?:sh|bash|zsh|dash|source|\.)\s+(?:<\s*)?<\()"
)

# Strictly linear-time single-pass tokenizer for eval/exec/Function(...b64decode/atob/Buffer.from...)
_CODE_B64_TOKEN_RE = re.compile(
    r"\b(?:exec|eval|Function)\s*\("
    r"|\bBuffer\.from\s*\("
    r"|\bb64decode\s*\("
    r"|\batob\s*\("
    r"|['\"]base64['\"]"
    r"|[()]"
)

_URL_RE = re.compile(r"https?://[^\s;&|'\"<>]+", re.IGNORECASE)
_CURL_REMOTE_NAME_RE = re.compile(r"(?:^|\s)(?:-[A-Za-z]*O|--remote-name)\b")
# Strip non-stdout FD redirects (`2>/dev/null`, `2>&1`, `0>/dev/null`, `>&2`, `1>&2`)
# before matching stdout redirection (`>`, `>>`, `>|`, `1>`, `&>`).
_NON_STDOUT_FD_REDIRECT_RE = re.compile(
    r"(?:(?<=^)|(?<=\s))"
    r"(?:(?:0|[2-9]|[0-9]{2,})(?:>>?|>\|)\s*(?:&\d+|'[^']*'|"
    r'"[^"]*"|'
    r"[^\s;&|'\"<>]+)"
    r"|(?:1|&)?(?:>>?|>\|)\s*&\d+)"
)
_STDOUT_REDIRECT_RE = re.compile(
    r"(?:1|&)?(?:>>?|>\|)\s*['\"]?([^\s;&|'\"<>]+)['\"]?"
)
_REDIRECT_OP_RE = re.compile(r"^(?:\d+|&)?(?:>>?|>\| |<&?|<>)$".replace(" ", ""))

# Coarse O(n) fallback patterns (used alongside the structured parser so no
# wrapper, quoting, or concatenation trick can drop detections).
_COARSE_PIPE_SPLIT_RE = re.compile(r"(?<!\|)(?<!>)\|(?!\|)&?")
_COARSE_CURL_WGET_RE = re.compile(r"(?:^|[^A-Za-z0-9_])(?:curl|wget)\b")
_COARSE_WORD_SPLIT_RE = re.compile(r"[\s;|&()'\"`<>{}@]+")
_COARSE_SEG_SPLIT_RE = re.compile(r"(?:&&|\|\||;|(?<![|><])&(?![&>]))")
_QUOTED_TERM_LIT_RE = re.compile(r"([\"'])([;&|()]{1,2})\1")
_COARSE_SHELL_CUT_RE = re.compile(r"(?<=[\w/-])(?:[\\\"'`$]|&(?!&))")
_XARGS_VALUE_FLAGS = frozenset(
    {
        "-a",
        "-d",
        "-E",
        "-I",
        "-L",
        "-n",
        "-P",
        "-s",
        "--arg-file",
        "--delimiter",
        "--eof",
        "--replace",
        "--max-lines",
        "--max-args",
        "--max-procs",
        "--max-chars",
    }
)
_STDBUF_VALUE_FLAGS = frozenset({"-i", "-o", "-e", "--input", "--output", "--error"})
_DOAS_VALUE_FLAGS = frozenset({"-u", "-C"})
_EXEC_TRIGGER_TERMS = (
    "curl",
    "wget",
    "b64decode",
    "atob",
    "buffer.from",
)


def _has_exec_trigger(text: str) -> bool:
    lowered = text.lower()
    if any(t in lowered for t in _EXEC_TRIGGER_TERMS):
        return True
    return "base64" in lowered and ("-d" in lowered or "--decode" in lowered)


def _strip_outer_quotes(token: str) -> str:
    lo = 0
    hi = len(token)
    while hi - lo >= 2 and token[lo] == token[hi - 1] and token[lo] in ("'", '"', "`"):
        lo += 1
        hi -= 1
    return token[lo:hi]


def _clean_cmd_token(token: str) -> str:
    """Strip outer/unbalanced quotes, escaped quotes, and leading `\\` or `@`
    (e.g. `\\bash`, `@bash`, `bash\"`, `bash\\\"`) from a command token in O(n)."""
    s = _strip_outer_quotes(token)
    lo = 0
    hi = len(s)
    while lo < hi:
        ch = s[lo]
        if ch == "\\" and lo + 1 < hi and s[lo + 1] in ('"', "'"):
            lo += 2
        elif ch in ('"', "'", "`", "@", "\\"):
            lo += 1
        else:
            break
    while hi > lo:
        ch = s[hi - 1]
        if ch in ('"', "'") and hi - 2 >= lo and s[hi - 2] == "\\":
            hi -= 2
        elif ch in ('"', "'", "`"):
            hi -= 1
        else:
            break
    return s[lo:hi]


def _is_interpreter(token: str) -> bool:
    return bool(_INTERPRETER_RE.match(_clean_cmd_token(token)))


def _cmd_basename_if_bare_or_abs(token: str) -> str:
    clean = _clean_cmd_token(token)
    if "/" not in clean:
        return clean
    if clean.startswith("/"):
        return PurePosixPath(clean).name
    return clean


def _strip_shell_comment(text: str) -> str:
    """Strip an unquoted trailing `# ...` shell comment in O(n) time, honoring
    `'...'`, `\"...\"`, ANSI-C `$'...'` quoting, and escaped spaces (`\\ #`)."""
    if "#" not in text:
        return text
    i = 0
    n = len(text)
    in_single = False
    in_ansi_single = False
    in_double = False
    escape = False
    prev_was_escaped = False
    while i < n:
        ch = text[i]
        if escape:
            escape = False
            prev_was_escaped = True
            i += 1
            continue
        if in_single:
            prev_was_escaped = False
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_ansi_single:
            prev_was_escaped = False
            if ch == "\\":
                escape = True
            elif ch == "'":
                in_ansi_single = False
            i += 1
            continue
        if in_double:
            prev_was_escaped = False
            if ch == "\\":
                escape = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\":
            escape = True
            prev_was_escaped = False
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            in_ansi_single = True
            prev_was_escaped = False
            i += 2
            continue
        if ch == "'":
            in_single = True
            prev_was_escaped = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            prev_was_escaped = False
            i += 1
            continue
        if (
            ch == "#"
            and not prev_was_escaped
            and (i == 0 or text[i - 1] in (" ", "\t", ";", "&", "|", "("))
        ):
            return text[:i]
        prev_was_escaped = False
        i += 1
    return text


_SHELL_WORD_STOP_CHARS = frozenset(" \t\r\n;|&()<>'\"`\\$")
_SHELL_DELIM_CHARS = frozenset(" \t\r\n;|&()<>")
_SHELL_WS_CHARS = frozenset(" \t\r\n")
_BRACE_OPEN_FOLLOW_CHARS = frozenset(" \t\r\n(<>")
_COMPOUND_OPEN_KEYWORDS = frozenset(
    {"{", "if", "while", "until", "for", "select", "do", "case"}
)
_COMPOUND_PREFIX_RE = re.compile(
    r"^(?:(?:!|coproc)(?=[ \t\r\n])|"
    r"time(?:[ \t]+(?:-p|--))*(?=[ \t\r\n])|"
    r"(?:function[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*\(\s*\)|"
    r"function[ \t]+[A-Za-z_][A-Za-z0-9_]*)"
    r"[ \t\r\n]*"
)
_COMPOUND_LINE_HINT_RE = re.compile(
    r"\b(?:if|for|select|while|until|do|case)\b"
)
_CURL_DOWNLOAD_HINT_RE = re.compile(
    r"(?:^|\s)(?:-[A-Za-z]*[oO]|--output|--remote-name)"
)


def _apply_shell_word_state(
    word: str,
    stack: list[str],
    at_cmd_pos: bool,
    prefix_state: str,
    *,
    next_ch: str,
) -> tuple[bool, str]:
    """Update shell compound-block nesting `stack` and `(at_cmd_pos,
    prefix_state)` for a standalone unquoted word token.

    `prefix_state` is `""`, `"func_name"` (immediately after `function`), or
    `"time_opt"` (immediately after `time`, accepting `-p` / `--`)."""
    top = stack[-1] if stack else ""
    if top in ("[[", "=("):
        if top == "[[" and word == "]]":
            stack.pop()
            return False, ""
        return False, ""
    if top == "case_head":
        if word == "in":
            stack[-1] = "case_pat"
            return True, ""
        return False, ""
    if top == "case_pat":
        if at_cmd_pos and word == "esac":
            stack.pop()
            return False, ""
        return False, ""
    if prefix_state == "func_name":
        return True, ""
    if prefix_state == "time_opt":
        if word == "-p":
            return True, "time_opt"
        if word == "--":
            return True, ""
        at_cmd_pos = True
    if not at_cmd_pos:
        return False, ""
    if word == "{":
        if not next_ch or next_ch in _BRACE_OPEN_FOLLOW_CHARS:
            if top == "for_head":
                stack[-1] = "{"
            else:
                stack.append("{")
            return True, ""
        return False, ""
    if word == "}":
        if top == "{":
            stack.pop()
        return False, ""
    if word == "[[":
        stack.append("[[")
        return False, ""
    if word == "if":
        stack.append("if")
        return True, ""
    if word in ("then", "elif", "else"):
        return True, ""
    if word == "fi":
        if top == "if":
            stack.pop()
        return False, ""
    if word in ("while", "until"):
        stack.append("loop_head")
        return True, ""
    if word in ("for", "select"):
        stack.append("for_head")
        return False, ""
    if word == "do":
        if top in ("loop_head", "for_head"):
            stack[-1] = "loop_body"
        else:
            stack.append("loop_body")
        return True, ""
    if word == "done":
        if top in ("loop_body", "loop_head", "for_head"):
            stack.pop()
        return False, ""
    if word == "case":
        stack.append("case_head")
        return False, ""
    if word == "esac":
        if top in ("case_body", "case_pat", "case_head"):
            stack.pop()
        return False, ""
    if word == "function":
        return False, "func_name"
    if word == "time":
        return True, "time_opt"
    if word in ("!", "coproc"):
        return True, ""
    return False, ""


_SHELL_CLAUSE_KEYWORDS = frozenset(
    {"then", "elif", "else", "do", "fi", "done", "esac", "{", "}"}
)


def _iter_shell_events(
    text: str,
    *,
    start: int = 0,
    stack: list[str] | None = None,
    at_cmd_pos: bool = True,
    stop_when_empty: bool = False,
    top_level_ops_only: bool = False,
    max_yield_depth: int | None = None,
    quote_state: list[str] | None = None,
) -> Iterator[tuple[str, int, int, str, int, int, bool, str]]:
    """Single-pass O(n) structural shell lexer honoring `'...'`, `\"...\"`,
    ANSI-C `$'...'`, backticks, `#` comments, parameter expansion `${...}`,
    array literals `=(...)`, subshells `(...)`/`$(...)`, `[[ ... ]]`, brace
    command groups `{ ...; }`, and compound commands (`if`/`fi`, `for`/`select`/
    `while`/`until`/`do`/`done`, `for ... { ... }`, `case`/`esac`).

    Mutates `stack` in place (and `quote_state[0]` if provided) and yields
    structural events:
    `(kind, tok_start, tok_end, tok, prev_depth, cur_depth, flag, cur_top)`
    where `kind` is one of `"open"`, `"close"`, `"paren_close"`, `"op"`, `"word"`.
    For `"paren_close"`, `flag` is True iff a `case` pattern just transitioned
    into `"case_body"`. For `"word"`, `flag` is `was_at_cmd_pos`.
    """
    if stack is None:
        stack = []
    paren_indices = [idx for idx, fr in enumerate(stack) if fr in ("(", "$(", "=(")]
    i = start
    n = len(text)
    initial_q = quote_state[0] if quote_state else ""
    in_single = initial_q == "'"
    in_ansi_single = initial_q == "$'"
    in_double = initial_q == '"'
    in_backtick = initial_q == "`"
    escape = False
    prev_was_escaped = False
    prefix_state = ""

    try:
        while i < n:
            if stop_when_empty and not stack:
                return
            ch = text[i]
            if escape:
                escape = False
                prev_was_escaped = True
                i += 1
                continue
            if in_single:
                prev_was_escaped = False
                if ch == "'":
                    in_single = False
                i += 1
                continue
            if in_ansi_single:
                prev_was_escaped = False
                if ch == "\\":
                    escape = True
                elif ch == "'":
                    in_ansi_single = False
                i += 1
                continue
            if in_double:
                prev_was_escaped = False
                if ch == "\\":
                    escape = True
                    i += 1
                    continue
                if ch == '"':
                    in_double = False
                    i += 1
                    continue
                # Inside `"..."`, `$(...)`, `${...}`, and `` `...` `` start a nested
                # quoting context so inner quotes (e.g. `"$(echo "it's")"`,
                # `"${x:-"it's"}"`, ``"`echo "it's"`"``) do not flip outer double-quote state.
                if ch == "$" and i + 1 < n and text[i + 1] == "(":
                    prev_depth = len(stack)
                    stack.append("dq")
                    stack.append("$(")
                    paren_indices.append(len(stack) - 1)
                    in_double = False
                    at_cmd_pos = True
                    prefix_state = ""
                    if not top_level_ops_only and (
                        max_yield_depth is None or prev_depth <= max_yield_depth
                    ):
                        yield ("open", i, i + 2, "$(", prev_depth, len(stack), True, "$(")
                    i += 2
                    continue
                if ch == "$" and i + 1 < n and text[i + 1] == "{":
                    prev_depth = len(stack)
                    stack.append("dq")
                    stack.append("${")
                    in_double = False
                    at_cmd_pos = False
                    prefix_state = ""
                    if not top_level_ops_only and (
                        max_yield_depth is None or prev_depth <= max_yield_depth
                    ):
                        yield ("open", i, i + 2, "${", prev_depth, len(stack), False, "${")
                    i += 2
                    continue
                if ch == "`":
                    prev_depth = len(stack)
                    stack.append("dq")
                    stack.append("`")
                    in_double = False
                    at_cmd_pos = True
                    prefix_state = ""
                    if not top_level_ops_only and (
                        max_yield_depth is None or prev_depth <= max_yield_depth
                    ):
                        yield ("open", i, i + 1, "`", prev_depth, len(stack), True, "`")
                    i += 1
                    continue
                i += 1
                continue
            if in_backtick:
                prev_was_escaped = False
                if ch == "\\":
                    escape = True
                elif ch == "`":
                    in_backtick = False
                i += 1
                continue
            if ch == "\\":
                escape = True
                prev_was_escaped = False
                at_cmd_pos = False
                prefix_state = ""
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "'":
                in_ansi_single = True
                prev_was_escaped = False
                at_cmd_pos = False
                prefix_state = ""
                i += 2
                continue
            if ch == "'":
                in_single = True
                prev_was_escaped = False
                at_cmd_pos = False
                prefix_state = ""
                i += 1
                continue
            if ch == '"':
                in_double = True
                prev_was_escaped = False
                at_cmd_pos = False
                prefix_state = ""
                i += 1
                continue
            if ch == "`":
                if stack and stack[-1] == "`":
                    prev_depth = len(stack)
                    stack.pop()
                    if stack and stack[-1] == "dq":
                        stack.pop()
                        in_double = True
                    while paren_indices and paren_indices[-1] >= len(stack):
                        paren_indices.pop()
                    at_cmd_pos = False
                    prefix_state = ""
                    cur_depth = len(stack)
                    if not top_level_ops_only and (
                        max_yield_depth is None or cur_depth <= max_yield_depth
                    ):
                        cur_top = stack[-1] if stack else ""
                        yield ("close", i, i + 1, "`", prev_depth, cur_depth, False, cur_top)
                    prev_was_escaped = False
                    i += 1
                    continue
                in_backtick = True
                prev_was_escaped = False
                at_cmd_pos = False
                prefix_state = ""
                i += 1
                continue

            # Inside `${...}` parameter expansion: track nested `${`/`$(` and close on `}`.
            if stack and stack[-1] == "${":
                prev_depth = len(stack)
                if ch == "$" and i + 1 < n and text[i + 1] == "{":
                    stack.append("${")
                    if not top_level_ops_only and (
                        max_yield_depth is None or prev_depth <= max_yield_depth
                    ):
                        yield ("open", i, i + 2, "${", prev_depth, len(stack), False, "${")
                    prev_was_escaped = False
                    i += 2
                    continue
                if ch == "$" and i + 1 < n and text[i + 1] == "(":
                    stack.append("$(")
                    paren_indices.append(len(stack) - 1)
                    at_cmd_pos = True
                    prefix_state = ""
                    if not top_level_ops_only and (
                        max_yield_depth is None or prev_depth <= max_yield_depth
                    ):
                        yield ("open", i, i + 2, "$(", prev_depth, len(stack), True, "$(")
                    prev_was_escaped = False
                    i += 2
                    continue
                if ch == "}":
                    stack.pop()
                    if stack and stack[-1] == "dq":
                        stack.pop()
                        in_double = True
                    while paren_indices and paren_indices[-1] >= len(stack):
                        paren_indices.pop()
                    at_cmd_pos = False
                    prefix_state = ""
                    cur_depth = len(stack)
                    if not top_level_ops_only and (
                        max_yield_depth is None or cur_depth <= max_yield_depth
                    ):
                        cur_top = stack[-1] if stack else ""
                        yield ("close", i, i + 1, "}", prev_depth, cur_depth, False, cur_top)
                    prev_was_escaped = False
                    i += 1
                    continue
                prev_was_escaped = False
                i += 1
                continue

            # Shell comment outside quotes: skip to newline without altering nesting state.
            if (
                ch == "#"
                and not prev_was_escaped
                and (i == 0 or text[i - 1] in (" ", "\t", "\n", ";", "&", "|", "("))
            ):
                nl = text.find("\n", i)
                i = n if nl == -1 else nl
                prev_was_escaped = False
                continue

            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                prev_depth = len(stack)
                stack.append("${")
                at_cmd_pos = False
                prefix_state = ""
                if not top_level_ops_only and (
                    max_yield_depth is None or prev_depth <= max_yield_depth
                ):
                    yield ("open", i, i + 2, "${", prev_depth, len(stack), False, "${")
                prev_was_escaped = False
                i += 2
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                prev_depth = len(stack)
                stack.append("$(")
                paren_indices.append(len(stack) - 1)
                at_cmd_pos = True
                prefix_state = ""
                if not top_level_ops_only and (
                    max_yield_depth is None or prev_depth <= max_yield_depth
                ):
                    yield ("open", i, i + 2, "$(", prev_depth, len(stack), True, "$(")
                prev_was_escaped = False
                i += 2
                continue
            if ch == "$":
                at_cmd_pos = False
                prefix_state = ""
                prev_was_escaped = False
                i += 1
                continue
            if ch == "(":
                prev_depth = len(stack)
                prev_top = stack[-1] if stack else ""
                was_cmd = at_cmd_pos
                is_array = (
                    i > 0
                    and text[i - 1] == "="
                    and not prev_was_escaped
                    and prev_top not in ("case_pat", "[[")
                )
                if is_array or prev_top == "=(":
                    stack.append("=(")
                    at_cmd_pos = False
                    opened_tok = "=("
                else:
                    stack.append("(")
                    if prev_top not in ("case_pat", "[["):
                        at_cmd_pos = True
                    opened_tok = "("
                paren_indices.append(len(stack) - 1)
                prefix_state = ""
                if not top_level_ops_only and (
                    max_yield_depth is None or prev_depth <= max_yield_depth
                ):
                    yield (
                        "open",
                        i,
                        i + 1,
                        opened_tok,
                        prev_depth,
                        len(stack),
                        was_cmd,
                        opened_tok,
                    )
                prev_was_escaped = False
                i += 1
                continue
            if ch == ")":
                prev_depth = len(stack)
                entered_case_body = False
                if stack and stack[-1] in ("$(", "=("):
                    popped_p = stack.pop()
                    if popped_p == "$(" and stack and stack[-1] == "dq":
                        stack.pop()
                        in_double = True
                    at_cmd_pos = False
                elif stack and stack[-1] == "(":
                    stack.pop()
                    if stack and stack[-1] == "case_pat":
                        stack[-1] = "case_body"
                        at_cmd_pos = True
                        entered_case_body = True
                    elif stack and stack[-1] in ("[[", "=("):
                        at_cmd_pos = False
                    else:
                        at_cmd_pos = True
                elif stack and stack[-1] == "case_pat":
                    stack[-1] = "case_body"
                    at_cmd_pos = True
                    entered_case_body = True
                elif paren_indices:
                    # O(1) amortized unwind to nearest matching paren opener.
                    while paren_indices and paren_indices[-1] >= len(stack):
                        paren_indices.pop()
                    if paren_indices:
                        match_idx = paren_indices.pop()
                        matched_kind = stack[match_idx]
                        del stack[match_idx:]
                        if matched_kind == "$(" and stack and stack[-1] == "dq":
                            stack.pop()
                            in_double = True
                        if matched_kind in ("$(", "=("):
                            at_cmd_pos = False
                        elif stack and stack[-1] == "case_pat":
                            stack[-1] = "case_body"
                            at_cmd_pos = True
                            entered_case_body = True
                        elif stack and stack[-1] in ("[[", "=("):
                            at_cmd_pos = False
                        else:
                            at_cmd_pos = True
                    else:
                        at_cmd_pos = True
                else:
                    at_cmd_pos = True
                while paren_indices and paren_indices[-1] >= len(stack):
                    paren_indices.pop()
                prefix_state = ""
                cur_depth = len(stack)
                if not top_level_ops_only and (
                    max_yield_depth is None
                    or prev_depth <= max_yield_depth
                    or cur_depth <= max_yield_depth
                ):
                    cur_top = stack[-1] if stack else ""
                    yield (
                        "paren_close",
                        i,
                        i + 1,
                        ")",
                        prev_depth,
                        cur_depth,
                        entered_case_body,
                        cur_top,
                    )
                prev_was_escaped = False
                i += 1
                continue
            if ch == "\n":
                if not (stack and stack[-1] == "=("):
                    at_cmd_pos = True
                prefix_state = ""
                prev_was_escaped = False
                i += 1
                continue
            if ch in (" ", "\t", "\r"):
                prev_was_escaped = False
                i += 1
                continue
            if ch in ("<", ">"):
                at_cmd_pos = False
                prefix_state = ""
                prev_was_escaped = False
                i += 1
                continue
            if ch == ";":
                prev_depth = len(stack)
                op = ";"
                op_len = 1
                if stack and stack[-1] == "case_body":
                    if text[i : i + 3] == ";;&":
                        stack[-1] = "case_pat"
                        op = ";;&"
                        op_len = 3
                    elif text[i : i + 2] in (";;", ";&"):
                        stack[-1] = "case_pat"
                        op = text[i : i + 2]
                        op_len = 2
                if not (stack and stack[-1] == "=("):
                    at_cmd_pos = True
                prefix_state = ""
                prev_was_escaped = False
                if (prev_depth == 0) or (
                    not top_level_ops_only
                    and (max_yield_depth is None or prev_depth <= max_yield_depth)
                ):
                    cur_top = stack[-1] if stack else ""
                    yield ("op", i, i + op_len, op, prev_depth, len(stack), True, cur_top)
                i += op_len
                continue
            if ch == "|":
                prev_ch = text[i - 1] if i > 0 else ""
                next_ch = text[i + 1] if i + 1 < n else ""
                if prev_ch == ">":
                    at_cmd_pos = False
                    prefix_state = ""
                    prev_was_escaped = False
                    i += 1
                    continue
                prev_depth = len(stack)
                if next_ch == "|":
                    op = "||"
                    op_len = 2
                    if not (stack and stack[-1] in ("[[", "=(")):
                        at_cmd_pos = True
                else:
                    op = "|&" if next_ch == "&" else "|"
                    op_len = len(op)
                    if not (stack and stack[-1] in ("case_pat", "[[", "=(")):
                        at_cmd_pos = True
                prefix_state = ""
                prev_was_escaped = False
                if (prev_depth == 0) or (
                    not top_level_ops_only
                    and (max_yield_depth is None or prev_depth <= max_yield_depth)
                ):
                    cur_top = stack[-1] if stack else ""
                    yield ("op", i, i + op_len, op, prev_depth, len(stack), True, cur_top)
                i += op_len
                continue
            if ch == "&":
                prev_ch = text[i - 1] if i > 0 else ""
                next_ch = text[i + 1] if i + 1 < n else ""
                if next_ch == "&":
                    prev_depth = len(stack)
                    if not (stack and stack[-1] in ("[[", "=(")):
                        at_cmd_pos = True
                    prefix_state = ""
                    prev_was_escaped = False
                    if (prev_depth == 0) or (
                        not top_level_ops_only
                        and (max_yield_depth is None or prev_depth <= max_yield_depth)
                    ):
                        cur_top = stack[-1] if stack else ""
                        yield ("op", i, i + 2, "&&", prev_depth, len(stack), True, cur_top)
                    i += 2
                    continue
                if prev_ch not in ("|", ">", "<") and next_ch != ">":
                    prev_depth = len(stack)
                    if not (stack and stack[-1] == "=("):
                        at_cmd_pos = True
                    prefix_state = ""
                    prev_was_escaped = False
                    if (prev_depth == 0) or (
                        not top_level_ops_only
                        and (max_yield_depth is None or prev_depth <= max_yield_depth)
                    ):
                        cur_top = stack[-1] if stack else ""
                        yield ("op", i, i + 1, "&", prev_depth, len(stack), True, cur_top)
                    i += 1
                    continue
                at_cmd_pos = False
                prefix_state = ""
                prev_was_escaped = False
                i += 1
                continue

            # Read contiguous unquoted word token.
            j = i
            while j < n and text[j] not in _SHELL_WORD_STOP_CHARS:
                j += 1
            word = text[i:j]
            left_ok = not prev_was_escaped and (
                i == 0 or text[i - 1] in _SHELL_DELIM_CHARS
            )
            right_ok = j == n or text[j] in _SHELL_DELIM_CHARS
            if left_ok and right_ok:
                prev_depth = len(stack)
                prev_top = stack[-1] if stack else ""
                was_cmd = at_cmd_pos
                at_cmd_pos, prefix_state = _apply_shell_word_state(
                    word,
                    stack,
                    at_cmd_pos,
                    prefix_state,
                    next_ch=(text[j] if j < n else ""),
                )
                if not top_level_ops_only:
                    cur_depth = len(stack)
                    cur_top = stack[-1] if stack else ""
                    if (
                        (
                            max_yield_depth is None
                            or prev_depth <= max_yield_depth
                            or cur_depth <= max_yield_depth
                        )
                        and (
                            cur_depth != prev_depth
                            or cur_top != prev_top
                            or (was_cmd and word in _SHELL_CLAUSE_KEYWORDS)
                        )
                    ):
                        yield (
                            "word",
                            i,
                            j,
                            word,
                            prev_depth,
                            cur_depth,
                            was_cmd,
                            cur_top,
                        )
            else:
                at_cmd_pos = False
                prefix_state = ""
            prev_was_escaped = False
            i = j
    finally:
        if quote_state is not None:
            if in_single:
                quote_state[0] = "'"
            elif in_ansi_single:
                quote_state[0] = "$'"
            elif in_double:
                quote_state[0] = '"'
            elif in_backtick:
                quote_state[0] = "`"
            else:
                quote_state[0] = ""


def _split_shell_top_level(text: str, *, mode: str) -> list[str]:
    """Split a shell string on top-level command separators (`mode="commands"`)
    or pipeline operators (`mode="pipeline"`) in a single O(n) pass."""
    if mode == "commands":
        if ";" not in text and "&" not in text and "|" not in text:
            s = text.strip()
            return [s] if s else []
        split_ops = (";", "&&", "||", "&")
    else:
        if "|" not in text:
            s = text.strip()
            return [s] if s else []
        split_ops = ("|", "|&")

    parts: list[str] = []
    seg_start = 0
    for kind, tok_start, tok_end, tok, prev_depth, _cur, _flag, _top in _iter_shell_events(
        text, top_level_ops_only=True
    ):
        if kind == "op" and prev_depth == 0 and tok in split_ops:
            seg = text[seg_start:tok_start].strip()
            if seg:
                parts.append(seg)
            seg_start = tok_end
    seg = text[seg_start:].strip()
    if seg:
        parts.append(seg)
    return parts


def _split_shell_commands(line: str) -> list[str]:
    """Split a logical shell line on unquoted top-level `&&`, `||`, `;`, and
    single `&` (preserving `|&`, `&>`, `>&\\d`, `<&\\d`, parenthesized groups,
    brace command groups `{ ...; }`, and compound blocks `if`/`for`/`while`/
    `until`/`case`) in O(n) time."""
    return _split_shell_top_level(line, mode="commands")


def _split_pipeline_stages(cmd: str) -> list[str]:
    """Split a command on unquoted top-level `|` or `|&` (never `||`, `>|`, or
    pipes nested inside subshells, brace groups, or compound blocks) in O(n)
    time."""
    return _split_shell_top_level(cmd, mode="pipeline")


def _extract_compound_clauses(stage: str) -> list[str]:
    """If `stage` is a shell compound command (`(...)`, `{ ...; }`, `if...fi`,
    `while`/`until`/`for`/`select`/`do...done`, `case...esac`), return its
    inner command clauses in a single O(n) pass; otherwise return `[]`."""
    s = stage.strip()
    if not s:
        return []
    for _ in range(4):
        m = _COMPOUND_PREFIX_RE.match(s)
        if not m:
            break
        s = s[m.end() :].lstrip()
    if not s:
        return []

    n = len(s)
    if s[0] == "(":
        stripped = _strip_outer_grouping_parens(s)
        if stripped != s:
            return [stripped] if stripped else []
        opener = "("
        k = 1
        stack = ["("]
        at_cmd_pos = True
        recording = True
    else:
        k = 0
        while k < n and s[k] not in _SHELL_WORD_STOP_CHARS:
            k += 1
        opener = s[:k]
        if opener not in _COMPOUND_OPEN_KEYWORDS:
            return []
        if opener == "{":
            if k < n and s[k] not in _BRACE_OPEN_FOLLOW_CHARS:
                return []
            stack = ["{"]
            at_cmd_pos = True
            recording = True
        else:
            if k < n and s[k] not in _SHELL_DELIM_CHARS:
                return []
            if opener == "if":
                stack = ["if"]
                at_cmd_pos = True
                recording = True
            elif opener in ("while", "until"):
                stack = ["loop_head"]
                at_cmd_pos = True
                recording = True
            elif opener in ("for", "select"):
                stack = ["for_head"]
                at_cmd_pos = False
                recording = False
            elif opener == "do":
                stack = ["loop_body"]
                at_cmd_pos = True
                recording = True
            else:  # case
                stack = ["case_head"]
                at_cmd_pos = False
                recording = False

    clauses: list[str] = []
    clause_start = k
    for kind, tok_start, tok_end, tok, prev_depth, cur_depth, flag, cur_top in _iter_shell_events(
        s,
        start=k,
        stack=stack,
        at_cmd_pos=at_cmd_pos,
        stop_when_empty=True,
        max_yield_depth=1,
    ):
        if opener == "(":
            if kind == "paren_close" and cur_depth == 0:
                if recording:
                    seg = s[clause_start:tok_start].strip()
                    if seg:
                        clauses.append(seg)
                    recording = False
                break
        elif opener == "{":
            if kind == "word" and tok == "}" and cur_depth == 0:
                if recording:
                    seg = s[clause_start:tok_start].strip()
                    if seg:
                        clauses.append(seg)
                    recording = False
                break
        elif opener == "if":
            if kind == "word" and prev_depth == 1 and flag and tok in ("then", "elif", "else"):
                seg = s[clause_start:tok_start].strip()
                if seg:
                    clauses.append(seg)
                clause_start = tok_end
            elif kind == "word" and tok == "fi" and cur_depth == 0:
                seg = s[clause_start:tok_start].strip()
                if seg:
                    clauses.append(seg)
                recording = False
                break
        elif opener in ("while", "until"):
            if kind == "word" and prev_depth == 1 and flag and tok == "do":
                seg = s[clause_start:tok_start].strip()
                if seg:
                    clauses.append(seg)
                clause_start = tok_end
            elif kind == "word" and tok == "done" and cur_depth == 0:
                seg = s[clause_start:tok_start].strip()
                if seg:
                    clauses.append(seg)
                recording = False
                break
        elif opener in ("for", "select"):
            if not recording and kind == "word" and prev_depth == 1 and flag and tok in ("do", "{"):
                recording = True
                clause_start = tok_end
            elif kind == "word" and tok in ("done", "}") and cur_depth == 0:
                if recording:
                    seg = s[clause_start:tok_start].strip()
                    if seg:
                        clauses.append(seg)
                    recording = False
                break
        elif opener == "do":
            if kind == "word" and tok == "done" and cur_depth == 0:
                seg = s[clause_start:tok_start].strip()
                if seg:
                    clauses.append(seg)
                recording = False
                break
        elif opener == "case":
            if kind == "paren_close" and cur_depth == 1 and flag:
                recording = True
                clause_start = tok_end
            elif kind == "op" and prev_depth == 1 and tok in (";;&", ";;", ";&") and cur_top == "case_pat":
                if recording:
                    seg = s[clause_start:tok_start].strip()
                    if seg:
                        clauses.append(seg)
                    recording = False
            elif kind == "word" and tok == "esac" and cur_depth == 0:
                if recording:
                    seg = s[clause_start:tok_start].strip()
                    if seg:
                        clauses.append(seg)
                    recording = False
                break

    if stack and recording:
        seg = s[clause_start:].strip()
        if seg:
            clauses.append(seg)
    return clauses


def _extract_nested_fragments(text: str) -> list[tuple[str, bool]]:
    """Extract embedded command fragments as `(fragment, is_subshell)` pairs from
    quoted strings (`'...'`, `\"...\"`), backticks (`` `...` ``), command
    substitutions `$(...)`, parenthesized groups `(...)`, and unclosed quote
    tails in a single O(n) pass.

    `is_subshell` is True for executable shell groupings (`(...)`, `$(...)`,
    `` `...` ``) and unclosed quote tails (which may follow a multi-line string
    closing quote), and False for complete quoted string literals."""
    fragments: list[tuple[str, bool]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            j = i + 2
            esc = False
            while j < n:
                c = text[j]
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == "'":
                    break
                j += 1
            inner = text[i + 2 : j].strip()
            if len(inner) >= 2:
                fragments.append((inner, j >= n))
            i = j + 1 if j < n else n
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            j = i + 1
            esc = False
            while j < n:
                c = text[j]
                if quote != "'" and esc:
                    esc = False
                elif quote != "'" and c == "\\":
                    esc = True
                elif c == quote:
                    break
                j += 1
            inner = text[i + 1 : j].strip()
            if len(inner) >= 2:
                is_sub = quote == "`" or j >= n
                fragments.append((inner, is_sub))
            i = j + 1 if j < n else n
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            j = i + 2
            depth = 1
            in_s = False
            in_d = False
            esc = False
            while j < n and depth > 0:
                c = text[j]
                if esc:
                    esc = False
                elif in_s:
                    if c == "'":
                        in_s = False
                elif in_d:
                    if c == "\\":
                        esc = True
                    elif c == '"':
                        in_d = False
                elif c == "\\":
                    esc = True
                elif c == "'":
                    in_s = True
                elif c == '"':
                    in_d = True
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            inner = text[i + 2 : j].strip()
            if inner:
                fragments.append((inner, True))
            i = j + 1 if j < n else n
            continue
        if ch == "(":
            j = i + 1
            depth = 1
            in_s = False
            in_d = False
            esc = False
            while j < n and depth > 0:
                c = text[j]
                if esc:
                    esc = False
                elif in_s:
                    if c == "'":
                        in_s = False
                elif in_d:
                    if c == "\\":
                        esc = True
                    elif c == '"':
                        in_d = False
                elif c == "\\":
                    esc = True
                elif c == "'":
                    in_s = True
                elif c == '"':
                    in_d = True
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            inner = text[i + 1 : j].strip()
            if inner:
                fragments.append((inner, True))
            i = j + 1 if j < n else n
            continue
        i += 1
    return fragments


def _strip_outer_grouping_parens(stage: str) -> str:
    """Strip balanced outermost grouping parentheses `(...)` in a single O(n) pass."""
    s = stage.strip()
    n = len(s)
    if n < 2 or s[0] != "(" or s[-1] != ")":
        return s

    left = 0
    while left < n and s[left] == "(":
        left += 1
    right = 0
    while right < n and s[n - 1 - right] == ")":
        right += 1
    max_strip = min(left, right)
    if max_strip == 0 or max_strip * 2 > n:
        return s

    depth = max_strip
    min_depth = max_strip
    in_s = False
    in_d = False
    esc = False
    for ch in s[max_strip : n - max_strip]:
        if esc:
            esc = False
            continue
        if in_s:
            if ch == "'":
                in_s = False
            continue
        if in_d:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_d = False
            continue
        if ch == "\\":
            esc = True
        elif ch == "'":
            in_s = True
        elif ch == '"':
            in_d = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < min_depth:
                min_depth = depth

    if depth != max_strip or min_depth <= 0:
        return s
    strip_count = min(max_strip, min_depth)
    return s[strip_count : n - strip_count].strip()


def _tokenize_shell_stage(stage: str) -> list[str]:
    """Tokenize a shell stage into tokens in O(n) time, stripping outer grouping
    parens, honoring `'...'`, `\"...\"`, and `$'...'`, and separating unquoted
    redirection operators (`>`, `>>`, `<`, `2>`, `&>`, etc.)."""
    s = _strip_outer_grouping_parens(stage)
    tokens: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(s)
    in_single = False
    in_ansi_single = False
    in_double = False
    escape = False
    while i < n:
        ch = s[i]
        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_ansi_single:
            buf.append(ch)
            if ch == "\\":
                escape = True
            elif ch == "'":
                in_ansi_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escape = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\":
            buf.append(ch)
            escape = True
            i += 1
            continue
        if ch == "$" and i + 1 < n and s[i + 1] == "'":
            in_ansi_single = True
            buf.append("$'")
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            i += 1
            continue
        if ch in (">", "<"):
            # Separate attached redirection operators (e.g. `bash>/dev/null`, `bash <i.sh`)
            # while keeping an explicit numeric/ampersand prefix (`2>`, `&>`) on the operator.
            if buf:
                prefix = "".join(buf)
                if prefix.isdigit() or prefix == "&":
                    buf = []
                else:
                    tokens.append(prefix)
                    buf = []
                    prefix = ""
            else:
                prefix = ""
            op = prefix + ch
            i += 1
            if i < n and (
                (ch == s[i])
                or s[i] == "&"
                or (ch == "<" and s[i] == ">")
                or (ch == ">" and s[i] == "|")
            ):
                op += s[i]
                i += 1
            tokens.append(op)
            continue
        buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _sudo_short_flag_takes_next(arg: str) -> bool:
    """POSIX getopt short-option rule for sudo: walk characters of `arg[1:]`
    left-to-right. The first value-taking option consumes the rest of the token
    if chars remain (e.g. `-uroot` -> False), or consumes the next token if it is
    the last char (e.g. `-u` or `-Eu` -> True)."""
    chars = arg[1:]
    for idx, ch in enumerate(chars):
        if ch in _SUDO_SHORT_VALUE_CHARS:
            return idx == len(chars) - 1
    return False


def _peel_command_prefixes(tokens: list[str]) -> tuple[list[str], list[str]]:
    """Peel leading shell keywords, leading redirects (`< file cmd`), env
    assignments (`K=V`), and privilege/wrapper commands (`sudo`, `env`,
    `command`, `exec`, `nohup`, `time`, `timeout`, `nice`, including full paths
    like `/usr/bin/env` and `/usr/bin/sudo` and `env -S ...`) in linear time.

    Returns (remaining_tokens, leading_stdin_targets)."""
    work = list(tokens)
    leading_inputs: list[str] = []
    i = 0
    env_s_expansions = 0
    while i < len(work):
        tok = work[i]
        # Leading redirect before command name (e.g. `< i.sh bash`, `>/dev/null ./i.sh`)
        if _REDIRECT_OP_RE.match(tok):
            if tok.endswith("<") and i + 1 < len(work):
                leading_inputs.append(work[i + 1])
            i += 2 if i + 1 < len(work) else 1
            continue
        if tok in _SHELL_PREFIX_KEYWORDS:
            i += 1
            continue
        if _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue

        cmd_name = _cmd_basename_if_bare_or_abs(tok)

        if cmd_name == "nohup":
            i += 1
            continue

        if cmd_name in ("command", "time", "setsid"):
            i += 1
            while i < len(work) and work[i].startswith("-"):
                flag = work[i]
                i += 1
                if flag == "--":
                    break
            continue

        if cmd_name == "doas":
            i += 1
            while i < len(work) and work[i].startswith("-"):
                flag = work[i]
                i += 1
                if flag == "--":
                    break
                if flag in _DOAS_VALUE_FLAGS and i < len(work):
                    i += 1
            continue

        if cmd_name == "stdbuf":
            i += 1
            while i < len(work) and work[i].startswith("-"):
                flag = work[i]
                i += 1
                if flag == "--":
                    break
                if flag in _STDBUF_VALUE_FLAGS and i < len(work):
                    i += 1
            continue

        if cmd_name == "xargs":
            i += 1
            while i < len(work) and work[i].startswith("-"):
                flag = work[i]
                i += 1
                if flag == "--":
                    break
                if flag in _XARGS_VALUE_FLAGS and i < len(work):
                    i += 1
            continue

        if cmd_name == "exec":
            i += 1
            while i < len(work) and work[i].startswith("-"):
                flag = work[i]
                i += 1
                if flag == "--":
                    break
                if flag == "-a" and i < len(work):
                    i += 1
            continue

        if cmd_name == "nice":
            i += 1
            while i < len(work) and work[i].startswith("-"):
                flag = work[i]
                i += 1
                if flag == "--":
                    break
                if flag in ("-n", "--adjustment") and i < len(work):
                    i += 1
            continue

        if cmd_name == "timeout":
            i += 1
            while i < len(work) and work[i].startswith("-"):
                flag = work[i]
                i += 1
                if flag == "--":
                    break
                if flag in _TIMEOUT_VALUE_FLAGS and i < len(work):
                    i += 1
            # Skip mandatory duration argument (e.g. `60`, `10s`)
            if i < len(work):
                i += 1
            continue

        if cmd_name == "env":
            i += 1
            while i < len(work):
                arg = work[i]
                if arg == "--":
                    i += 1
                    break
                if arg in ("-S", "--split-string"):
                    i += 1
                    if i < len(work) and env_s_expansions < 4:
                        env_s_expansions += 1
                        split_tokens = _tokenize_shell_stage(
                            _strip_outer_quotes(work[i])
                        )
                        work = work[: i] + split_tokens + work[i + 1 :]
                    break
                if arg.startswith("--split-string="):
                    val = arg.split("=", 1)[1]
                    i += 1
                    if env_s_expansions < 4:
                        env_s_expansions += 1
                        split_tokens = _tokenize_shell_stage(_strip_outer_quotes(val))
                        work = work[:i] + split_tokens + work[i:]
                    break
                if arg.startswith("-S") and len(arg) > 2:
                    val = arg[2:]
                    i += 1
                    if env_s_expansions < 4:
                        env_s_expansions += 1
                        split_tokens = _tokenize_shell_stage(_strip_outer_quotes(val))
                        work = work[:i] + split_tokens + work[i:]
                    break
                if arg in _ENV_VALUE_FLAGS:
                    i += 2
                    continue
                if arg.startswith("-"):
                    i += 1
                    continue
                if _ENV_ASSIGN_RE.match(arg):
                    i += 1
                    continue
                break
            continue

        if cmd_name == "sudo":
            i += 1
            while i < len(work):
                arg = work[i]
                if arg == "--":
                    i += 1
                    break
                if arg in _SUDO_LONG_VALUE_FLAGS:
                    i += 2
                    continue
                if arg.startswith("--"):
                    i += 1
                    continue
                if arg.startswith("-") and len(arg) >= 2 and "=" not in arg:
                    if _sudo_short_flag_takes_next(arg):
                        i += 2
                    else:
                        i += 1
                    continue
                if arg.startswith("-"):
                    i += 1
                    continue
                if _ENV_ASSIGN_RE.match(arg):
                    i += 1
                    continue
                break
            continue

        break
    return work[i:], leading_inputs


def _stage_starts_with_shell_exec(stage: str) -> bool:
    tokens, _inputs = _peel_command_prefixes(_tokenize_shell_stage(stage))
    if not tokens:
        return False
    return _is_interpreter(tokens[0])


def _stage_starts_with_curl_or_wget(stage: str) -> bool:
    tokens, _inputs = _peel_command_prefixes(_tokenize_shell_stage(stage))
    if not tokens:
        return False
    return bool(_CURL_WGET_CMD_RE.match(_strip_outer_quotes(tokens[0])))


def _stage_has_proc_sub_shell_exec(stage: str) -> bool:
    for m in _PROC_SUB_EXEC_RE.finditer(stage):
        if _stage_starts_with_shell_exec(m.group(1)):
            return True
    return False


def _extract_executable_substitutions(stage: str) -> list[tuple[str, bool]]:
    """Extract command/process substitutions (`$(...)`, `` `...` ``, `<(...)`)
    outside single quotes as `(inner, is_proc_sub)` pairs in a single O(n) pass."""
    if "$(" not in stage and "`" not in stage and "<(" not in stage:
        return []
    subs: list[tuple[str, bool]] = []
    i = 0
    n = len(stage)
    in_single = False
    in_ansi_single = False
    in_double = False
    escape = False
    while i < n:
        ch = stage[i]
        if escape:
            escape = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_ansi_single:
            if ch == "\\":
                escape = True
            elif ch == "'":
                in_ansi_single = False
            i += 1
            continue
        if ch == "\\":
            escape = True
            i += 1
            continue
        if not in_double and ch == "$" and i + 1 < n and stage[i + 1] == "'":
            in_ansi_single = True
            i += 2
            continue
        if not in_double and ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "`":
            j = i + 1
            esc = False
            while j < n:
                c = stage[j]
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == "`":
                    break
                j += 1
            inner = stage[i + 1 : j].strip()
            if inner:
                subs.append((inner, False))
            i = j + 1 if j < n else n
            continue
        if (ch == "$" or (not in_double and ch == "<")) and i + 1 < n and stage[i + 1] == "(":
            is_proc = ch == "<"
            j = i + 2
            depth = 1
            in_s = False
            in_d = False
            esc = False
            while j < n and depth > 0:
                c = stage[j]
                if esc:
                    esc = False
                elif in_s:
                    if c == "'":
                        in_s = False
                elif in_d:
                    if c == "\\":
                        esc = True
                    elif c == '"':
                        in_d = False
                elif c == "\\":
                    esc = True
                elif c == "'":
                    in_s = True
                elif c == '"':
                    in_d = True
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            inner = stage[i + 2 : j].strip()
            if inner:
                subs.append((inner, is_proc))
            i = j + 1 if j < n else n
            continue
        i += 1
    return subs


_INERT_STACK_FRAMES = frozenset({"for_head", "case_head", "case_pat", "=(", "[["})


def _iter_leaf_commands(text: str) -> Iterator[str]:
    """Yield leaf simple-command segments inside `text` in a single O(n) pass,
    stripping compound wrapper syntax (`{`, `}`, `(`, `)`, `if`/`then`/`elif`/
    `else`/`fi`, `while`/`until`/`do`/`done`, `for`/`select` headers, `case`
    headers/patterns/`esac`) and skipping inert contexts (`=(...)`, `[[...]]`,
    `${...}`). Handles arbitrary nesting depth in strictly O(n) time."""
    stack: list[str] = []
    inert_flags: list[bool] = []
    seg_start = 0
    in_inert = False
    for kind, tok_start, tok_end, tok, prev_d, cur_d, flag, cur_top in _iter_shell_events(
        text, stack=stack
    ):
        # Keep `inert_flags` synchronized with `stack` in O(1) amortized time.
        if cur_d > prev_d:
            for idx_new in range(prev_d, cur_d):
                frame = stack[idx_new]
                if frame == "$(":
                    inert_flags.append(False)
                elif frame in _INERT_STACK_FRAMES:
                    inert_flags.append(True)
                else:
                    inert_flags.append(inert_flags[-1] if inert_flags else False)
        elif cur_d < prev_d:
            del inert_flags[cur_d:]
        if cur_d > 0:
            # Recompute top frame inertness (handles both in-place transitions like
            # `for_head` -> `{` / `case_pat` -> `case_body` and pop+transition on `(pat)`).
            frame = stack[-1]
            if frame == "$(":
                inert_flags[-1] = False
            elif frame in _INERT_STACK_FRAMES:
                inert_flags[-1] = True
            else:
                inert_flags[-1] = inert_flags[-2] if cur_d >= 2 else False

        if kind == "open" and tok == "${":
            continue
        if kind == "close" and tok == "}":
            continue
        if cur_top == "${":
            continue
        was_inert = in_inert
        next_inert = inert_flags[-1] if inert_flags else False
        if not was_inert:
            if kind in ("op", "open", "paren_close") or (kind == "word" and flag):
                seg = text[seg_start:tok_start].strip()
                if seg:
                    yield seg
                seg_start = tok_end
        elif not next_inert:
            seg_start = tok_end
        in_inert = next_inert
    if not in_inert:
        seg = text[seg_start:].strip()
        if seg:
            yield seg


def _stage_contains_curl_or_wget(stage: str, *, _depth: int = 0) -> bool:
    """Return True iff `stage` invokes curl/wget directly, at any depth inside
    a compound command (`{ ...; }`, `(...)`, `if`/`for`/`while`/`until`/
    `case`), or inside an executable command/process substitution (`$(...)`,
    `` `...` ``, `<(...)`) in single-pass O(n) time."""
    if "curl" not in stage and "wget" not in stage:
        return False
    if _stage_starts_with_curl_or_wget(stage):
        return True
    for leaf in _iter_leaf_commands(stage):
        if "curl" not in leaf and "wget" not in leaf:
            continue
        if _stage_starts_with_curl_or_wget(leaf):
            return True
        if _depth < 3 and ("$(" in leaf or "`" in leaf or "<(" in leaf):
            for sub, _is_proc in _extract_executable_substitutions(leaf):
                if sub != leaf and _stage_contains_curl_or_wget(sub, _depth=_depth + 1):
                    return True
    return False


def _stage_contains_shell_exec(stage: str) -> bool:
    """Return True iff `stage` invokes a shell/interpreter directly, via
    `>(shell)`, or at any depth inside a compound command (`{ ...; }`, `(...)`,
    `if`, `while`, etc.) in single-pass O(n) time."""
    if _stage_starts_with_shell_exec(stage) or _stage_has_proc_sub_shell_exec(stage):
        return True
    for leaf in _iter_leaf_commands(stage):
        if _stage_starts_with_shell_exec(leaf) or _stage_has_proc_sub_shell_exec(leaf):
            return True
    return False


def _stage_executes_non_pipe_download(stage: str) -> bool:
    """Return True iff `stage` feeds a downloader (including compound-wrapped
    downloaders) into a shell/interpreter without a top-level pipe via process
    substitution `<(...)`, inline `-c`/`-e`/`--eval` code flags, here-strings
    `<<<`, `eval`, or output process substitution `> >(...)`."""
    if "curl" not in stage and "wget" not in stage:
        return False
    if ">(" in stage and _stage_has_proc_sub_shell_exec(stage) and _stage_contains_curl_or_wget(stage):
        return True
    if "$(" not in stage and "`" not in stage and "<(" not in stage:
        return False
    tokens, _inputs = _peel_command_prefixes(_tokenize_shell_stage(stage))
    if not tokens:
        return False
    cmd = _clean_cmd_token(tokens[0])
    is_interp = _is_interpreter(tokens[0])
    is_source = cmd in ("source", ".")
    if not (is_interp or is_source):
        return False
    cmd_base = _cmd_basename_if_bare_or_abs(tokens[0])
    subs = _extract_executable_substitutions(stage)
    if not subs:
        return False
    if cmd_base == "eval":
        return any(_stage_contains_curl_or_wget(sub) for sub, _p in subs)
    # Process substitution `<(...)` fed to any interpreter or `source`/`.`
    if any(_stage_contains_curl_or_wget(sub) for sub, is_proc in subs if is_proc):
        return True
    if not is_interp:
        return False
    # Here-string `<<< ...` fed to any interpreter
    hs_idx = stage.find("<<<")
    if hs_idx != -1:
        hs_subs = _extract_executable_substitutions(stage[hs_idx + 3 :])
        if any(_stage_contains_curl_or_wget(sub) for sub, _p in hs_subs):
            return True
    # Inline code flags `-c` / `-e` / `--eval` before the first positional arg
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            break
        if _REDIRECT_OP_RE.match(tok):
            idx += 2
            continue
        if not tok.startswith("-"):
            break
        is_code_flag = (
            tok in ("-c", "-e", "--eval")
            or (
                not tok.startswith("--")
                and len(tok) >= 2
                and tok[1:].isalpha()
                and tok[-1] in ("c", "e")
            )
        )
        if is_code_flag and idx + 1 < len(tokens):
            arg_subs = _extract_executable_substitutions(tokens[idx + 1])
            if any(_stage_contains_curl_or_wget(sub) for sub, _p in arg_subs):
                return True
            idx += 2
            continue
        idx += 1
    return False


def _slice_until_cmd_terminator(text: str, start: int) -> str:
    """Return `text[start:end]` up to the first top-level command terminator
    (`;`, `&&`, `||`, `&`) or unmatched closer without rescanning the tail of
    long lines."""
    n = len(text)
    j = start
    while j < n and text[j] in (" ", "\t", "\r"):
        j += 1
    if j >= n or text[j] in (";", "&", "}", ")", "\n") or text[j : j + 2] == "||":
        return ""
    for kind, tok_start, _tok_end, tok, prev_depth, _cur, _flag, _top in _iter_shell_events(
        text, start=j, top_level_ops_only=True
    ):
        if kind == "op" and prev_depth == 0 and tok in (";", "&&", "||", "&"):
            return text[j:tok_start]
    return text[j:]


def _trailing_stdout_redirect_target(text: str, start: int = 0) -> str | None:
    """Extract a stdout redirection target (`> file`, `>| file`, `1> file`,
    `&> file`) immediately following a closing compound token before any
    command terminator or pipe."""
    if text.find(">", start) == -1:
        return None
    head = _slice_until_cmd_terminator(text, start)
    if not head or ">" not in head:
        return None
    # Stop before any top-level pipe `|` (redirection applies to the compound block itself)
    pipe_stages = _split_pipeline_stages("x " + head)
    redir_part = pipe_stages[0][2:] if pipe_stages else head
    if ">" not in redir_part:
        return None
    rest_stdout_only = _NON_STDOUT_FD_REDIRECT_RE.sub(" ", redir_part)
    m = _STDOUT_REDIRECT_RE.search(rest_stdout_only)
    if not m:
        return None
    target = _strip_outer_quotes(m.group(1))
    if not target or target in ("-", "/dev/null"):
        return None
    return target


def _extract_compound_redirect_target(seg: str) -> str | None:
    """If `seg` is a compound command (`{ ...; }`, `if ... fi`, `for ... done`,
    etc.) containing curl/wget whose outer stdout is redirected to a file
    (`if true; then curl ...; fi > i.sh`), return the output target filename."""
    if ">" not in seg or ("curl" not in seg and "wget" not in seg):
        return None
    s = seg.strip()
    for _ in range(4):
        m = _COMPOUND_PREFIX_RE.match(s)
        if not m:
            break
        s = s[m.end() :].lstrip()
    if not s:
        return None
    n = len(s)
    if s[0] == "(":
        k = 1
        stack = ["("]
        at_cmd_pos = True
    else:
        k = 0
        while k < n and s[k] not in _SHELL_WORD_STOP_CHARS:
            k += 1
        opener = s[:k]
        if opener not in _COMPOUND_OPEN_KEYWORDS:
            return None
        if opener == "{":
            if k < n and s[k] not in _BRACE_OPEN_FOLLOW_CHARS:
                return None
            stack = ["{"]
            at_cmd_pos = True
        else:
            if k < n and s[k] not in _SHELL_DELIM_CHARS:
                return None
            if opener == "if":
                stack = ["if"]
                at_cmd_pos = True
            elif opener in ("while", "until"):
                stack = ["loop_head"]
                at_cmd_pos = True
            elif opener in ("for", "select"):
                stack = ["for_head"]
                at_cmd_pos = False
            elif opener == "do":
                stack = ["loop_body"]
                at_cmd_pos = True
            else:
                stack = ["case_head"]
                at_cmd_pos = False

    close_end = -1
    for _kind, _ts, tok_end, _tok, _pd, cur_depth, _flag, _top in _iter_shell_events(
        s,
        start=k,
        stack=stack,
        at_cmd_pos=at_cmd_pos,
        stop_when_empty=True,
        max_yield_depth=1,
    ):
        if cur_depth == 0:
            close_end = tok_end
            break
    if close_end == -1 or close_end >= n:
        return None
    target = _trailing_stdout_redirect_target(s, close_end)
    if target is not None and _stage_contains_curl_or_wget(s[:close_end]):
        return target
    return None


def _collect_compound_download_targets(
    seg: str, downloaded: _DownloadTargetIndex
) -> None:
    """Collect download targets from curl/wget invocations nested at any depth
    inside a compound command segment in a single O(n) pass."""
    if "curl" not in seg and "wget" not in seg:
        return
    if (
        "wget" not in seg
        and ">" not in seg
        and not _CURL_DOWNLOAD_HINT_RE.search(seg)
    ):
        return
    outer_target = _extract_compound_redirect_target(seg)
    if outer_target is not None:
        downloaded.add(outer_target)
    for leaf in _iter_leaf_commands(seg):
        if "curl" not in leaf and "wget" not in leaf:
            continue
        target = _extract_download_target(leaf)
        if target is not None:
            downloaded.add(target)


def _line_produces_curl_or_wget_stdout(clean: str) -> bool:
    """Return True iff `clean` invokes curl/wget writing to stdout (not solely
    to an explicit file output target) so an enclosing multiline compound block
    piped to a shell would feed remote content to that shell."""
    if "curl" not in clean and "wget" not in clean:
        return False
    for cmd in _split_shell_commands(clean):
        if "curl" not in cmd and "wget" not in cmd:
            continue
        if _extract_download_target(cmd) is not None:
            continue
        for stage in _split_pipeline_stages(cmd):
            if _stage_contains_curl_or_wget(stage):
                return True
    return False


def _trailing_pipe_has_shell_exec(text: str, start: int = 0) -> bool:
    """Return True iff the portion of a logical line immediately following a
    closing compound token (`}`, `fi`, `done`, `esac`, `)`) pipes into a shell
    or interpreter before any command terminator."""
    head = _slice_until_cmd_terminator(text, start)
    if not head or "|" not in head:
        return False
    stages = _split_pipeline_stages("x " + head)
    if len(stages) < 2:
        return False
    return any(_stage_contains_shell_exec(st) for st in stages[1:])


def _extract_heredocs(line: str, *, initial_quote: str = "") -> list[tuple[str, bool]]:
    """Extract unquoted here-doc declarations (`<<EOF`, `<<-EOF`, `<<'EOF'`,
    `<<"EOF"`, `<<$'EOF'`, `<<\\EOF`, `<<EOF#` — never `<<<` and never bit
    shifts inside `$((...))`, `((...))`, `$[...]`, `a[...]`, `[[...]]`, or
    `${...}`) as `(delimiter, strip_tabs)` tuples in O(n) time."""
    if "<<" not in line:
        return []
    heredocs: list[tuple[str, bool]] = []
    i = 0
    n = len(line)
    in_single = initial_quote == "'"
    in_ansi_single = initial_quote == "$'"
    in_double = initial_quote == '"'
    in_backtick = initial_quote == "`"
    escape = False
    prev_was_escaped = False
    # Track contexts where `<<` is a bit-shift/inert operator, not a here-doc:
    # `"((", "$((", "$(", "${", "$[", "[", "[[", "dq"`
    ctx_stack: list[str] = []

    while i < n:
        ch = line[i]
        if escape:
            escape = False
            prev_was_escaped = True
            i += 1
            continue
        if in_single:
            prev_was_escaped = False
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_ansi_single:
            prev_was_escaped = False
            if ch == "\\":
                escape = True
            elif ch == "'":
                in_ansi_single = False
            i += 1
            continue
        if in_double:
            prev_was_escaped = False
            if ch == "\\":
                escape = True
                i += 1
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "$" and i + 2 < n and line[i + 1 : i + 3] == "((":
                ctx_stack.append("dq")
                ctx_stack.append("$((")
                in_double = False
                i += 3
                continue
            if ch == "$" and i + 1 < n and line[i + 1] == "(":
                ctx_stack.append("dq")
                ctx_stack.append("$(")
                in_double = False
                i += 2
                continue
            if ch == "$" and i + 1 < n and line[i + 1] == "{":
                ctx_stack.append("dq")
                ctx_stack.append("${")
                in_double = False
                i += 2
                continue
            if ch == "$" and i + 1 < n and line[i + 1] == "[":
                ctx_stack.append("dq")
                ctx_stack.append("$[")
                in_double = False
                i += 2
                continue
            if ch == "`":
                ctx_stack.append("dq")
                ctx_stack.append("`")
                in_double = False
                i += 1
                continue
            i += 1
            continue
        if in_backtick:
            prev_was_escaped = False
            if ch == "\\":
                escape = True
            elif ch == "`":
                in_backtick = False
            i += 1
            continue
        if ch == "\\":
            escape = True
            prev_was_escaped = False
            i += 1
            continue
        if ch == "$" and i + 1 < n and line[i + 1] == "'":
            in_ansi_single = True
            prev_was_escaped = False
            i += 2
            continue
        if ch == "'":
            in_single = True
            prev_was_escaped = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            prev_was_escaped = False
            i += 1
            continue
        if ch == "`":
            if ctx_stack and ctx_stack[-1] == "`":
                ctx_stack.pop()
                if ctx_stack and ctx_stack[-1] == "dq":
                    ctx_stack.pop()
                    in_double = True
                prev_was_escaped = False
                i += 1
                continue
            in_backtick = True
            prev_was_escaped = False
            i += 1
            continue
        if ch == ";" and ctx_stack:
            # Unclosed stray `[` or `[[` cannot span across a command terminator `;`
            # into a subsequent here-doc (e.g. `echo [[; cat <<EOF`).
            while ctx_stack and ctx_stack[-1] in ("[", "[["):
                ctx_stack.pop()
            prev_was_escaped = False
            i += 1
            continue
        if (
            ch == "#"
            and not prev_was_escaped
            and not (ctx_stack and ctx_stack[-1] == "${")
            and (i == 0 or line[i - 1] in (" ", "\t", "\n", ";", "&", "|", "("))
        ):
            break

        # Arithmetic / expansion / subscript openers
        if ch == "$" and i + 2 < n and line[i + 1 : i + 3] == "((":
            ctx_stack.append("$((")
            prev_was_escaped = False
            i += 3
            continue
        if ch == "$" and i + 1 < n and line[i + 1] == "(":
            ctx_stack.append("$(")
            prev_was_escaped = False
            i += 2
            continue
        if ch == "$" and i + 1 < n and line[i + 1] == "{":
            ctx_stack.append("${")
            prev_was_escaped = False
            i += 2
            continue
        if ch == "$" and i + 1 < n and line[i + 1] == "[":
            ctx_stack.append("$[")
            prev_was_escaped = False
            i += 2
            continue
        if ch == "(" and i + 1 < n and line[i + 1] == "(":
            ctx_stack.append("((")
            prev_was_escaped = False
            i += 2
            continue
        if ch == "(" and ctx_stack and ctx_stack[-1] in ("((", "$((", "("):
            ctx_stack.append("(")
            prev_was_escaped = False
            i += 1
            continue
        if ch == ")" and ctx_stack:
            if ctx_stack[-1] in ("((", "$((") and i + 1 < n and line[i + 1] == ")":
                popped = ctx_stack.pop()
                if popped == "$((" and ctx_stack and ctx_stack[-1] == "dq":
                    ctx_stack.pop()
                    in_double = True
                prev_was_escaped = False
                i += 2
                continue
            if ctx_stack[-1] in ("(", "$("):
                popped = ctx_stack.pop()
                if popped == "$(" and ctx_stack and ctx_stack[-1] == "dq":
                    ctx_stack.pop()
                    in_double = True
                prev_was_escaped = False
                i += 1
                continue
        if ch == "}" and ctx_stack and ctx_stack[-1] == "${":
            ctx_stack.pop()
            if ctx_stack and ctx_stack[-1] == "dq":
                ctx_stack.pop()
                in_double = True
            prev_was_escaped = False
            i += 1
            continue
        if ch == "[" and i + 1 < n and line[i + 1] == "[":
            ctx_stack.append("[[")
            prev_was_escaped = False
            i += 2
            continue
        if ch == "[" and i > 0 and (line[i - 1].isalnum() or line[i - 1] in ("_", "]")):
            # Array subscript `a[1<<2]=3` is arithmetic context in bash.
            ctx_stack.append("[")
            prev_was_escaped = False
            i += 1
            continue
        if ch == "]" and ctx_stack:
            if ctx_stack[-1] == "[[" and i + 1 < n and line[i + 1] == "]":
                ctx_stack.pop()
                prev_was_escaped = False
                i += 2
                continue
            if ctx_stack[-1] in ("$[", "["):
                popped = ctx_stack.pop()
                if popped == "$[" and ctx_stack and ctx_stack[-1] == "dq":
                    ctx_stack.pop()
                    in_double = True
                prev_was_escaped = False
                i += 1
                continue

        # Only treat `<<` as a here-doc when NOT inside arithmetic/subscript/expansion!
        in_arith_or_inert = any(
            fr in ("((", "$((", "$[", "[", "[[", "${") for fr in ctx_stack
        )
        if not in_arith_or_inert and ch == "<" and i + 1 < n and line[i + 1] == "<":
            if i + 2 < n and line[i + 2] == "<":
                prev_was_escaped = False
                i += 3
                continue
            j = i + 2
            strip_tabs = False
            if j < n and line[j] == "-":
                strip_tabs = True
                j += 1
            while j < n and line[j] in (" ", "\t"):
                j += 1
            delim_chars: list[str] = []
            q_char = ""
            esc_d = False
            while j < n:
                c = line[j]
                if esc_d:
                    delim_chars.append(c)
                    esc_d = False
                    j += 1
                    continue
                if q_char:
                    if q_char != "'" and c == "\\":
                        esc_d = True
                    elif c == q_char:
                        q_char = ""
                    else:
                        delim_chars.append(c)
                    j += 1
                    continue
                if c in (" ", "\t", "\r", "\n", ";", "&", "|", "(", ")", "<", ">"):
                    break
                if c == "#" and not delim_chars:
                    break
                if c == "$" and j + 1 < n and line[j + 1] == "'":
                    q_char = "'"
                    j += 2
                    continue
                if c == "\\":
                    esc_d = True
                elif c in ("'", '"'):
                    q_char = c
                else:
                    delim_chars.append(c)
                j += 1
            delim = "".join(delim_chars)
            if delim:
                heredocs.append((delim, strip_tabs))
            prev_was_escaped = False
            i = j
            continue
        prev_was_escaped = False
        i += 1
    return heredocs


def _update_multiline_compound_blocks(
    clean: str,
    line_no: int,
    open_blocks: list[list[Any]],
    quote_state: list[str],
    downloaded: _DownloadTargetIndex,
    *,
    matched_curl: bool,
    matched_b64: bool,
) -> list[tuple[str, int, str]]:
    """Track open shell compound blocks and multi-line quote state across
    logical lines so:
    - multi-line `{ ... }`, `if ... fi`, `for`/`while`/`until ... done`,
      `case ... esac`, and `(...)` blocks piped to a shell (including when the
      download appears on the closing line) are caught;
    - multi-line compound blocks redirected to a file (`{ ... } > i.sh`) register
      the output target in `downloaded`;
    - multi-line compound sinks (`curl ... | {\\nbash\\n}`, `curl ... | while ...`)
      catch interpreters inside the sink block."""
    if (
        not open_blocks
        and not quote_state[0]
        and "{" not in clean
        and "(" not in clean
        and "'" not in clean
        and '"' not in clean
        and "`" not in clean
        and not _COMPOUND_LINE_HINT_RE.search(clean)
    ):
        return []

    hits: list[tuple[str, int, str]] = []

    # Stack entry format: `[kind, has_curl, has_b64, sink_curl, sink_b64, from_prior]`.
    work: list[list[Any]] = [
        [b[0], b[1], b[2], b[3], b[4], True] for b in open_blocks
    ]
    kind_stack: list[str] = [b[0] for b in open_blocks]
    seg_start = 0
    first_redir_end = -1

    def _record_segment(seg_text: str) -> tuple[bool, bool]:
        nonlocal matched_curl, matched_b64
        s = seg_text.strip()
        if not s:
            return False, False
        seg_curl = _line_produces_curl_or_wget_stdout(s)
        seg_b64 = _has_b64_decode_stage(s)
        if work:
            if any(entry[3] for entry in work) and not matched_curl and _stage_contains_shell_exec(s):
                hits.append(("remote_exec_pipe_to_shell", line_no, clean))
                matched_curl = True
            if any(entry[4] for entry in work) and not matched_b64 and _stage_contains_shell_exec(s):
                hits.append(("base64_decoded_exec", line_no, clean))
                matched_b64 = True
        return seg_curl, seg_b64

    def _sync_after_step(
        kind: str,
        tok_start: int,
        tok_end: int,
        tok: str,
        prev_len: int,
        flag: bool,
        cur_top: str,
    ) -> None:
        nonlocal matched_curl, matched_b64, seg_start, first_redir_end
        cur_len = len(kind_stack)
        if kind == "paren_close" and flag and cur_top == "case_body":
            # Finished a `case` pattern `pat)`: discard pattern text, start arm body.
            if cur_len > 0 and len(work) == cur_len:
                work[-1][0] = cur_top
            seg_start = tok_end
            return
        if kind == "op" and tok in (";;&", ";;", ";&") and cur_top == "case_pat":
            # Finished a `case` arm body on this line: record downloads/sinks before `;;`.
            seg_curl, seg_b64 = _record_segment(clean[seg_start:tok_start])
            if work:
                work[-1][1] = work[-1][1] or seg_curl
                work[-1][2] = work[-1][2] or seg_b64
                if len(work) == cur_len:
                    work[-1][0] = cur_top
            seg_start = tok_end
            return
        if cur_len > prev_len:
            for new_kind in kind_stack[prev_len:]:
                if len(work) < 128:
                    work.append([new_kind, False, False, False, False, False])
        elif cur_len < prev_len:
            # Evaluate any download/sink on this line immediately preceding the closing token!
            seg_curl, seg_b64 = _record_segment(clean[seg_start:tok_start])
            seg_start = tok_end
            popped_count = prev_len - cur_len
            for idx_pop in range(popped_count):
                if not work:
                    break
                _pkind, p_curl, p_b64, _ps_curl, _ps_b64, from_prior = work.pop()
                if idx_pop == 0:
                    p_curl = p_curl or seg_curl
                    p_b64 = p_b64 or seg_b64
                if from_prior and (p_curl or p_b64):
                    if _trailing_pipe_has_shell_exec(clean, tok_end):
                        if p_curl and not matched_curl:
                            hits.append(("remote_exec_pipe_to_shell", line_no, clean))
                            matched_curl = True
                        if p_b64 and not matched_b64:
                            hits.append(("base64_decoded_exec", line_no, clean))
                            matched_b64 = True
                    else:
                        if p_curl:
                            redir_target = _trailing_stdout_redirect_target(clean, tok_end)
                            if redir_target is not None:
                                downloaded.add(redir_target)
                                if first_redir_end == -1:
                                    first_redir_end = tok_end
                        if work:
                            work[-1][1] = work[-1][1] or p_curl
                            work[-1][2] = work[-1][2] or p_b64
                elif work:
                    work[-1][1] = work[-1][1] or p_curl
                    work[-1][2] = work[-1][2] or p_b64
        elif cur_len > 0 and len(work) == cur_len:
            work[-1][0] = cur_top

    if not open_blocks:
        # No prior-line block can close on this line; scan without mid-line yields
        # and persist whatever compound openers remain open at end of line.
        for _ev in _iter_shell_events(
            clean,
            start=0,
            stack=kind_stack,
            at_cmd_pos=True,
            stop_when_empty=False,
            top_level_ops_only=True,
            quote_state=quote_state,
        ):
            pass
        work = [[k, False, False, False, False, False] for k in kind_stack[:128]]
    else:
        for kind, tok_start, tok_end, tok, prev_depth, cur_depth, flag, cur_top in _iter_shell_events(
            clean,
            start=0,
            stack=kind_stack,
            at_cmd_pos=True,
            stop_when_empty=False,
            quote_state=quote_state,
        ):
            if (
                cur_depth != prev_depth
                or (kind == "paren_close" and flag and cur_top == "case_body")
                or (kind == "op" and tok in (";;&", ";;", ";&") and cur_top == "case_pat")
                or (cur_depth > 0 and len(work) == cur_depth and work[-1][0] != cur_top)
            ):
                _sync_after_step(kind, tok_start, tok_end, tok, prev_depth, flag, cur_top)

    # Check ONCE per line (avoiding O(closers * len) rescans) if any newly
    # redirected compound output target is executed later on this same closing line.
    if first_redir_end != -1 and not matched_curl:
        tail_cmds = _split_shell_commands("x " + clean[first_redir_end:])
        for extra_cmd in tail_cmds[1:]:
            exec_t = _match_stage_executes_target(
                _split_pipeline_stages(extra_cmd),
                downloaded,
            )
            if exec_t is not None:
                hits.append(
                    (
                        "remote_exec_pipe_to_shell",
                        line_no,
                        f"download-then-exec {exec_t}",
                    )
                )
                matched_curl = True
                break

    # Persist compound blocks plus `dq`, `$(`, `${`, `` ` ``, and `=(` across
    # lines so multi-line `"$(...)"`, `"${...}"`, ``"`...`"``, and `x=(...)`
    # balance cleanly on their closing line (e.g. `)"` / `}"`). Only drop
    # unclosed single-line `[[` frames.
    persisted: list[list[Any]] = []
    for entry in work:
        if entry[0] == "[[":
            if persisted:
                persisted[-1][1] = persisted[-1][1] or entry[1]
                persisted[-1][2] = persisted[-1][2] or entry[2]
            continue
        persisted.append([entry[0], entry[1], entry[2], entry[3], entry[4]])

    if persisted:
        rem = clean[seg_start:].strip()
        if rem:
            # Check if this line is inside an active multiline sink (e.g. `curl ... | {\n bash \n}`)
            if not matched_curl and any(b[3] for b in persisted) and _stage_contains_shell_exec(rem):
                hits.append(("remote_exec_pipe_to_shell", line_no, clean))
                matched_curl = True
            if not matched_b64 and any(b[4] for b in persisted) and _stage_contains_shell_exec(rem):
                hits.append(("base64_decoded_exec", line_no, clean))
                matched_b64 = True
            if _line_produces_curl_or_wget_stdout(rem):
                persisted[-1][1] = True
            if _has_b64_decode_stage(rem):
                persisted[-1][2] = True

        # Detect newly opened multiline compound sink (`curl ... | {`, `curl ... | if ...`,
        # `curl ... | while ...`, `base64 -d | {`, etc.) on this line!
        if len(persisted) > len(open_blocks) and "|" in clean:
            line_cmds = _split_shell_commands(clean)
            if line_cmds:
                sink_stages = _split_pipeline_stages(line_cmds[-1])
                if len(sink_stages) >= 2:
                    upstream = sink_stages[:-1]
                    if any(_stage_contains_curl_or_wget(st) for st in upstream):
                        persisted[-1][3] = True
                    if any(_has_b64_decode_stage(st) for st in upstream):
                        persisted[-1][4] = True

    open_blocks[:] = persisted[:64]
    return hits


def _find_code_eval_b64(line: str) -> str | None:
    """Strictly O(n) detector for Python/JS eval/exec/Function wrapping
    b64decode(), atob(), or Buffer.from(..., 'base64')."""
    if "b64decode" not in line and "atob" not in line and "Buffer.from" not in line:
        return None
    stack: list[tuple[bool, bool]] = []  # (is_exec_call, is_buffer_from)
    active_exec = 0
    active_buf = 0
    for m in _CODE_B64_TOKEN_RE.finditer(line):
        tok = m.group(0)
        if tok == "(":
            stack.append((False, False))
        elif tok == ")":
            if stack:
                was_exec, was_buf = stack.pop()
                if was_exec:
                    active_exec -= 1
                if was_buf:
                    active_buf -= 1
        elif tok.startswith(("exec", "eval", "Function")):
            stack.append((True, False))
            active_exec += 1
        elif tok.startswith("Buffer.from"):
            stack.append((False, True))
            active_buf += 1
        elif tok.startswith(("b64decode", "atob")):
            stack.append((False, False))
            if active_exec > 0:
                return tok
        elif tok in ("'base64'", '"base64"'):
            if active_exec > 0 and active_buf > 0:
                return f"Buffer.from({tok})"
    return None


def _url_basename(segment: str) -> str | None:
    m = _URL_RE.search(segment)
    if not m:
        return None
    parsed_path = urlparse(m.group(0)).path
    name = PurePosixPath(parsed_path).name
    return name if name and name not in (".", "..", "/") else None


def _extract_flag_output_target(tokens: list[str], *, tool: str) -> str | None:
    """Extract explicit `-o`/`--output` (curl) or `-O`/`--output-document` (wget),
    supporting attached short-option values (`curl -oi.sh`, `wget -Oi.sh`)."""
    target_char = "o" if tool == "curl" else "O"
    long_flag = "--output" if tool == "curl" else "--output-document"
    other_value_chars = (
        _CURL_OTHER_SHORT_VALUE_CHARS
        if tool == "curl"
        else _WGET_OTHER_SHORT_VALUE_CHARS
    )

    i = 1
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            break
        if _REDIRECT_OP_RE.match(tok):
            i += 2
            continue
        if tok == long_flag:
            if i + 1 < n:
                return _strip_outer_quotes(tokens[i + 1])
            return None
        if tok.startswith(f"{long_flag}="):
            return _strip_outer_quotes(tok.split("=", 1)[1])
        if tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
            chars = tok[1:]
            for idx, ch in enumerate(chars):
                if ch == target_char:
                    if idx + 1 < len(chars):
                        val = chars[idx + 1 :]
                        if val.startswith("="):
                            val = val[1:]
                        return _strip_outer_quotes(val)
                    if i + 1 < n:
                        return _strip_outer_quotes(tokens[i + 1])
                    return None
                if ch in other_value_chars:
                    if idx + 1 == len(chars):
                        i += 1
                    break
        i += 1
    return None


def _extract_download_target(segment: str) -> str | None:
    """Extract the local filename produced by a curl or wget command segment.

    Requires curl/wget to be the command (after peeling prefixes and stripping
    trailing `# ...` comments), prefers explicit output flags (`-o`/`--output`,
    `-O`/`--output-document`, including attached `-oi.sh`/`-Oi.sh`) over stdout
    redirection (`>`, `1>`, `&>`), and ignores non-stdout FD redirects such as
    `2>/dev/null` or `2>&1`.
    """
    clean_seg = _strip_shell_comment(segment).strip()
    if not clean_seg:
        return None
    if (
        "wget" not in clean_seg
        and ">" not in clean_seg
        and not _CURL_DOWNLOAD_HINT_RE.search(clean_seg)
    ):
        return None
    tokens, _inputs = _peel_command_prefixes(_tokenize_shell_stage(clean_seg))
    if not tokens:
        return None
    cmd = _strip_outer_quotes(tokens[0])
    if not _CURL_WGET_CMD_RE.match(cmd):
        return None
    tool = PurePosixPath(cmd).name

    rest_stdout_only = _NON_STDOUT_FD_REDIRECT_RE.sub(" ", clean_seg)
    target: str | None = None
    flag_candidate = _extract_flag_output_target(tokens, tool=tool)
    if flag_candidate is not None:
        if flag_candidate == "-":
            m_redir = _STDOUT_REDIRECT_RE.search(rest_stdout_only)
            target = m_redir.group(1) if m_redir else None
        else:
            target = flag_candidate
    else:
        m_redir = _STDOUT_REDIRECT_RE.search(rest_stdout_only)
        if m_redir:
            target = m_redir.group(1)
        elif tool == "curl":
            if _CURL_REMOTE_NAME_RE.search(clean_seg):
                target = _url_basename(clean_seg)
        else:
            target = _url_basename(clean_seg)

    if not target or target in ("-", "/dev/null"):
        return None
    return _strip_outer_quotes(target)


def _normalize_target_path(ref: str) -> str:
    clean = _strip_outer_quotes(ref)
    if not clean:
        return ""
    norm = PurePosixPath(clean).as_posix()
    return norm if norm != "." else clean


class _DownloadTargetIndex:
    """O(1) indexed tracker for downloaded targets in download-then-execute checks."""

    def __init__(self) -> None:
        self.exact: dict[str, str] = {}
        self.by_basename: dict[str, str] = {}
        self.var_basenames: dict[str, str] = {}

    def __bool__(self) -> bool:
        return bool(self.exact)

    def add(self, target: str) -> None:
        norm = _normalize_target_path(target)
        if not norm:
            return
        self.exact.setdefault(norm, norm)
        base = PurePosixPath(norm).name
        if base and base not in (".", "..", "/") and not base.startswith("$"):
            self.by_basename.setdefault(base, norm)
            if norm.startswith("$"):
                self.var_basenames.setdefault(base, norm)

    def match(self, ref: str, *, allow_bare: bool) -> str | None:
        clean = _strip_outer_quotes(ref)
        if not clean:
            return None
        has_path = "/" in clean or clean.startswith(("./", "/", "$", "~"))
        norm = _normalize_target_path(clean)
        if norm in self.exact and (allow_bare or has_path):
            return self.exact[norm]
        # Match executed target by last path component whenever an interpreter /
        # source receives a path or direct execution invokes a path containing `/`.
        if allow_bare or has_path:
            base = PurePosixPath(norm).name
            if base in self.by_basename:
                return self.by_basename[base]
        return None


def _has_b64_decode_stage(text: str) -> bool:
    return (
        "base64" in text
        and ("-d" in text or "-D" in text or "--decode" in text)
        and bool(_BASE64_DECODE_STAGE_RE.search(text))
    )


def _find_shell_b64_non_pipe(clean: str) -> str | None:
    """Strictly O(n) detector for shell command/process substitution wrapping
    base64 decode without quadratic backtracking."""
    if "base64" not in clean or (
        "-d" not in clean and "-D" not in clean and "--decode" not in clean
    ):
        return None
    wrappers = list(_BASE64_SHELL_WRAPPER_RE.finditer(clean))
    if not wrappers:
        return None
    w_idx = 0
    for m_b64 in _BASE64_DECODE_STAGE_RE.finditer(clean):
        while w_idx + 1 < len(wrappers) and wrappers[w_idx + 1].end() <= m_b64.start():
            w_idx += 1
        last_wrap = wrappers[w_idx]
        if last_wrap.end() > m_b64.start():
            continue
        if last_wrap.group(0).endswith("(") and ")" in clean[last_wrap.end() : m_b64.start()]:
            continue
        return clean[last_wrap.start() : m_b64.end()]
    return None


def _extract_download_target_coarse(segment: str) -> str | None:
    """Coarse fallback download-target extractor for segments with unknown
    leading wrappers (e.g. `RUN curl -o i.sh U`, `f() { curl -o i.sh U; }`)."""
    clean_seg = _strip_shell_comment(segment).strip()
    if not clean_seg or ("curl" not in clean_seg and "wget" not in clean_seg):
        return None
    m = _COARSE_CURL_WGET_RE.search(clean_seg)
    if not m:
        return None
    # Start right at `curl` or `wget`
    idx = clean_seg.find("curl", m.start())
    idx_w = clean_seg.find("wget", m.start())
    if idx == -1 or (idx_w != -1 and idx_w < idx):
        idx = idx_w
    if idx == -1:
        return None
    return _extract_download_target(clean_seg[idx:])


def _precompute_closing_quote_flags(text: str) -> list[bool]:
    """Return a boolean array `flags[i]` that is True iff `text[i]` is a quote
    (`"`, `'`, `` ` ``) attached to the end of a token and followed by 0+
    quotes/escaped-quotes, then 0+ spaces/tabs, then `,`, `)`, `;`, or
    end-of-string. Runs in strictly O(n) time even on long quote runs."""
    n = len(text)
    ws_to_end = [False] * (n + 1)
    ws_to_end[n] = True
    q_to_end = [False] * (n + 1)
    q_to_end[n] = True
    i = n - 1
    while i >= 0:
        ch = text[i]
        if ch in (",", ")", ";"):
            ws_to_end[i] = True
        elif ch in (" ", "\t"):
            ws_to_end[i] = ws_to_end[i + 1]
        if ch in ('"', "'", "`"):
            q_to_end[i] = q_to_end[i + 1]
        elif ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
            q_to_end[i] = q_to_end[i + 2]
        else:
            q_to_end[i] = ws_to_end[i]
        i -= 1

    flags = [False] * n
    for idx in range(1, n):
        if (
            text[idx] in ('"', "'", "`")
            and text[idx - 1] not in (" ", "\t", "=", "(", ",", "[", "{")
            and q_to_end[idx + 1]
        ):
            flags[idx] = True
    return flags


def _trim_trailing_host_call_args(text: str) -> str:
    """Trim trailing host-language call arguments after an unmatched closing
    string quote (e.g. `bash\", { stdio: \"inherit\" }` -> `bash`,
    `sudo -E bash', opts` -> `sudo -E bash`, `bash\\\"\", opts` -> `bash`),
    while preserving balanced shell quotes like `env A=\"x-y\" bash`."""
    closing_flags = _precompute_closing_quote_flags(text)
    i = 0
    n = len(text)
    in_single = False
    in_double = False
    escape = False
    while i < n:
        ch = text[i]
        if escape:
            escape = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escape = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'"):
            if closing_flags[i + 1]:
                return text[:i].rstrip()
            escape = True
            i += 1
            continue
        if ch in ('"', "'", "`"):
            if closing_flags[i]:
                return text[:i].rstrip()
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            i += 1
            continue
        i += 1
    return text


def _coarse_split_stage_terminators(stage: str) -> tuple[str, bool, str]:
    """Split a single pipe stage into `(head_part, has_terminator, tail_part)`
    stopping `head_part` at the first command terminator (`&&`, `||`, `;`, or
    unmatched `)`), ignoring terminators inside quote pairs that balance within
    the stage. Handles balanced subshells like `(cd /tmp && bash)`, short quoted
    delimiter literals like `cut -d';'`, and case prefixes like
    `(case x in y) curl U` cleanly."""
    stage = _QUOTED_TERM_LIT_RE.sub(
        lambda m: m.group(1) + "_" * len(m.group(2)) + m.group(1), stage
    )
    s = stage.strip()
    if not s:
        return "", False, ""

    def _scan_terminators(text: str, start: int) -> tuple[int | None, int | None]:
        """Return (first_term_start, last_term_end) outside balanced parens and
        balanced quote pairs in strictly O(n) time."""
        if not any(c in text for c in (";", "&", "|", ")")):
            return None, None
        m = len(text)
        closing_flags = _precompute_closing_quote_flags(text)
        last_single = -1
        last_double = -1
        k = start
        esc_pre = False
        while k < m:
            c = text[k]
            if esc_pre:
                esc_pre = False
                k += 1
                continue
            if c == "\\":
                esc_pre = True
                k += 1
                continue
            if c == "'":
                last_single = k
            elif c == '"':
                last_double = k
            k += 1

        first_start: int | None = None
        last_end: int | None = None
        depth = 0
        in_single = False
        in_double = False
        escape = False
        i = start
        while i < m:
            ch = text[i]
            if escape:
                escape = False
                i += 1
                continue
            if in_single:
                if ch == "'":
                    in_single = False
                i += 1
                continue
            if in_double:
                if ch == "\\":
                    escape = True
                elif ch == '"':
                    in_double = False
                i += 1
                continue
            if ch == "\\":
                escape = True
                i += 1
                continue
            if ch == "'" and i < last_single and not closing_flags[i]:
                in_single = True
                i += 1
                continue
            if ch == '"' and i < last_double and not closing_flags[i]:
                in_double = True
                i += 1
                continue
            if ch == "(":
                depth += 1
                i += 1
                continue
            if ch == ")":
                if depth > 0:
                    depth -= 1
                    i += 1
                    continue
                if first_start is None:
                    first_start = i
                last_end = i + 1
                i += 1
                continue
            if depth == 0:
                if ch == ";":
                    if first_start is None:
                        first_start = i
                    last_end = i + 1
                    i += 1
                    continue
                if ch in ("&", "|") and i + 1 < m and text[i + 1] == ch:
                    if first_start is None:
                        first_start = i
                    last_end = i + 2
                    i += 2
                    continue
            i += 1
        return first_start, last_end

    if s[0] == "(":
        depth = 0
        end = -1
        in_s = False
        in_d = False
        esc = False
        for idx, ch in enumerate(s):
            if esc:
                esc = False
                continue
            if in_s:
                if ch == "'":
                    in_s = False
                continue
            if in_d:
                if ch == "\\":
                    esc = True
                elif ch == '"':
                    in_d = False
                continue
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_s = True
            elif ch == '"':
                in_d = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end != -1:
            head_part = s[: end + 1].strip()
            after_close = s[end + 1 :].strip()
            if not after_close:
                return head_part, False, ""
            first_t, last_e = _scan_terminators(s, end + 1)
            if first_t is not None and last_e is not None:
                return head_part, True, s[last_e:].strip()
            # Non-empty command immediately follows closing `)` (e.g. `(case x in y) curl U`)
            return head_part, True, after_close

    first_t, last_e = _scan_terminators(s, 0)
    if first_t is not None and last_e is not None:
        return s[:first_t].strip(), True, s[last_e:].strip()
    return s, False, ""


def _coarse_stage_is_shell_exec(head_part: str) -> bool:
    """Return True iff `head_part` (bounded before `&&`/`||`/`;`/unmatched `)`)
    invokes a shell/interpreter at command position after stripping quotes,
    grouping parens, backslashes, trailing host-call arguments, and known
    wrappers."""
    s = head_part.strip()
    if not s:
        return False
    if _stage_has_proc_sub_shell_exec(s):
        return True
    if s.startswith("(") and s.endswith(")"):
        inner = _strip_outer_grouping_parens(s)
        for sub in _split_shell_commands(inner):
            if _stage_starts_with_shell_exec(sub):
                return True
        return False
    # Strip leading unmatched quote/escaped-quote/brace noise and trailing host-call args
    lo = 0
    n_s = len(s)
    while lo < n_s:
        ch = s[lo]
        if ch == "\\" and lo + 1 < n_s and s[lo + 1] in ('"', "'"):
            lo += 2
        elif ch in ('"', "'", "`", "{", " ", "\t"):
            lo += 1
        else:
            break
    cleaned = _trim_trailing_host_call_args(s[lo:])
    if _stage_starts_with_shell_exec(cleaned):
        return True
    # Class-wide cut fallback: test up to 4 candidate prefixes cut right before
    # a quote or single `&` following a word/path character (catches `bash"]`,
    # `bash" }`, `bash" :`, `bash" +`, `bash&`, etc.).
    cut_src = head_part.strip().lstrip("\\\"'`{ ")
    for n, m in enumerate(_COARSE_SHELL_CUT_RE.finditer(cut_src)):
        if n >= 4:
            break
        if _stage_starts_with_shell_exec(cut_src[: m.start()]):
            return True
    return False


def _coarse_scan_line(
    clean: str,
    line_no: int,
    downloaded: _DownloadTargetIndex,
    *,
    matched_curl: bool,
    matched_b64: bool,
) -> list[tuple[str, int, str]]:
    """Strictly O(n) quote-agnostic coarse fallback over one non-comment
    logical line with command-terminator boundaries and command-position
    interpreter checks."""
    hits: list[tuple[str, int, str]] = []
    if not clean:
        return hits

    # 1. Bounded coarse pipe-to-shell / base64-pipe-to-shell (single `|`, never `||` or `>|`)
    if "|" in clean and (not matched_curl or not matched_b64):
        coarse_stages = _COARSE_PIPE_SPLIT_RE.split(clean)
        if len(coarse_stages) >= 2:
            seen_curl = False
            seen_b64 = False
            for stage in coarse_stages:
                head_part, has_term, tail_part = _coarse_split_stage_terminators(stage)
                if seen_curl and not matched_curl and _coarse_stage_is_shell_exec(head_part):
                    hits.append(("remote_exec_pipe_to_shell", line_no, clean))
                    matched_curl = True
                if seen_b64 and not matched_b64 and _coarse_stage_is_shell_exec(head_part):
                    hits.append(("base64_decoded_exec", line_no, clean))
                    matched_b64 = True
                if has_term:
                    seen_curl = bool(_COARSE_CURL_WGET_RE.search(tail_part))
                    seen_b64 = _has_b64_decode_stage(tail_part)
                else:
                    if not seen_curl and _COARSE_CURL_WGET_RE.search(head_part):
                        seen_curl = True
                    if not seen_b64 and _has_b64_decode_stage(head_part):
                        seen_b64 = True

    # 2. Coarse download tracking + download-then-execute fallback (strictly O(n))
    if not matched_curl and (downloaded or "curl" in clean or "wget" in clean):
        for seg in _COARSE_SEG_SPLIT_RE.split(clean):
            seg_s = seg.strip()
            if not seg_s:
                continue
            target = _extract_download_target_coarse(seg_s)
            if target is not None:
                downloaded.add(target)
                continue
            if not downloaded:
                continue
            seen_interp = False
            for raw_w in _COARSE_WORD_SPLIT_RE.split(seg_s):
                if not raw_w:
                    continue
                w = raw_w.lstrip("\\@")
                if not w:
                    continue
                if _is_interpreter(w) or w == "source":
                    seen_interp = True
                    continue
                if seen_interp:
                    hit = downloaded.match(w, allow_bare=True)
                    if hit is not None:
                        hits.append(
                            (
                                "remote_exec_pipe_to_shell",
                                line_no,
                                f"download-then-exec {hit}",
                            )
                        )
                        matched_curl = True
                        break
                if w.startswith("./"):
                    hit = downloaded.match(w, allow_bare=False)
                    if hit is not None:
                        hits.append(
                            (
                                "remote_exec_pipe_to_shell",
                                line_no,
                                f"download-then-exec {hit}",
                            )
                        )
                        matched_curl = True
                        break
            if matched_curl:
                break

    return hits


def _match_stage_executes_target(
    stages: list[str],
    index: _DownloadTargetIndex,
    *,
    allow_direct_exec: bool = True,
) -> str | None:
    """Check in O(tokens) time whether any stage in `stages` executes a target
    in `index` directly, via an interpreter/source/stdin-redirect, or via
    `cat <target> | bash`."""
    if not index:
        return None

    stage_parsed: list[tuple[list[str], list[str]]] = []
    for stage in stages:
        tokens, leading_inputs = _peel_command_prefixes(_tokenize_shell_stage(stage))
        stage_parsed.append((tokens, leading_inputs))

    # Check single-stage execution
    for tokens, leading_inputs in stage_parsed:
        if not tokens:
            continue
        cmd = _strip_outer_quotes(tokens[0])
        raw_args = tokens[1:]

        # Separate ordinary args from stdin-redirect args (`bash <i.sh`)
        args: list[str] = []
        stdin_refs: list[str] = list(leading_inputs)
        k = 0
        while k < len(raw_args):
            t = raw_args[k]
            if _REDIRECT_OP_RE.match(t):
                if t.endswith("<") and k + 1 < len(raw_args):
                    stdin_refs.append(raw_args[k + 1])
                k += 2
                continue
            args.append(t)
            k += 1

        if _is_interpreter(cmd):
            for arg in args:
                hit = index.match(arg, allow_bare=True)
                if hit is not None:
                    return hit
            for ref in stdin_refs:
                hit = index.match(ref, allow_bare=True)
                if hit is not None:
                    return hit

        if cmd in ("source", ".") and args:
            hit = index.match(args[0], allow_bare=True)
            if hit is not None:
                return hit

        if allow_direct_exec:
            hit = index.match(cmd, allow_bare=False)
            if hit is not None:
                return hit

    # Check multi-stage pipeline execution: `cat i.sh | bash` (or `head`/`tee`/stdin redirect)
    if len(stage_parsed) >= 2:
        piped_target: str | None = None
        for idx_s, (tokens, leading_inputs) in enumerate(stage_parsed):
            if piped_target is not None and tokens and _is_interpreter(tokens[0]):
                return piped_target
            if piped_target is None:
                for ref in leading_inputs:
                    hit = index.match(ref, allow_bare=True)
                    if hit is not None:
                        piped_target = hit
                        break
            if piped_target is None and tokens:
                cmd_name = _cmd_basename_if_bare_or_abs(tokens[0])
                if cmd_name in _PIPE_READER_CMDS:
                    for arg in tokens[1:]:
                        if _REDIRECT_OP_RE.match(arg):
                            continue
                        hit = index.match(arg, allow_bare=True)
                        if hit is not None:
                            piped_target = hit
                            break
                elif idx_s + 1 < len(stage_parsed):
                    # Check `< target` on any earlier stage piped into a shell
                    k = 1
                    while k < len(tokens):
                        if _REDIRECT_OP_RE.match(tokens[k]) and tokens[k].endswith("<") and k + 1 < len(tokens):
                            hit = index.match(tokens[k + 1], allow_bare=True)
                            if hit is not None:
                                piped_target = hit
                                break
                            k += 2
                            continue
                        k += 1
    return None


def _scan_fragment_for_exec(
    fragment: str,
    line_no: int,
    *,
    is_js_like: bool,
    downloaded: _DownloadTargetIndex,
    depth: int,
    matched_curl: bool,
    matched_b64: bool,
    allow_direct_exec: bool = True,
) -> tuple[list[tuple[str, int, str]], bool, bool]:
    """Scan one shell/code fragment and (up to depth 3) any embedded quoted,
    `$(...)`, backtick, or `(...)` fragments in strictly linear time."""
    hits: list[tuple[str, int, str]] = []
    clean = fragment.strip() if is_js_like else _strip_shell_comment(fragment).strip()
    if not clean:
        return hits, matched_curl, matched_b64

    has_pipe = "|" in clean
    has_dl_tool = "curl" in clean or "wget" in clean
    commands = _split_shell_commands(clean) if (has_pipe or has_dl_tool or downloaded) else []

    # 1. Pipeline analysis
    if has_pipe:
        for cmd in commands:
            stages = _split_pipeline_stages(cmd)
            if len(stages) >= 2:
                seen_curl_stage = False
                seen_b64_stage = False
                for stage in stages:
                    if seen_curl_stage and not matched_curl:
                        if _stage_contains_shell_exec(stage):
                            hits.append(("remote_exec_pipe_to_shell", line_no, cmd))
                            matched_curl = True
                    if seen_b64_stage and not matched_b64:
                        if _stage_contains_shell_exec(stage):
                            hits.append(("base64_decoded_exec", line_no, cmd))
                            matched_b64 = True
                    if not seen_curl_stage and _stage_contains_curl_or_wget(stage):
                        seen_curl_stage = True
                    if not seen_b64_stage and _has_b64_decode_stage(stage):
                        seen_b64_stage = True

    # 2. Non-pipe curl/wget exec patterns (guarded so lines without curl/wget cost O(1))
    if not matched_curl and has_dl_tool:
        for pat in _CURL_NON_PIPE_PATTERNS:
            m = pat.search(clean)
            if m:
                hits.append(("remote_exec_pipe_to_shell", line_no, m.group(0)))
                matched_curl = True
                break
        if not matched_curl and ("$(" in clean or "`" in clean or "<(" in clean or ">(" in clean):
            for cmd in commands:
                if "curl" not in cmd and "wget" not in cmd:
                    continue
                for stage in _split_pipeline_stages(cmd):
                    if _stage_executes_non_pipe_download(stage):
                        hits.append(("remote_exec_pipe_to_shell", line_no, cmd))
                        matched_curl = True
                        break
                if matched_curl:
                    break

    # 3. Download-then-execute tracking and O(1) indexed matching
    clauses_by_idx: dict[int, list[str]] = {}
    if not matched_curl and (has_dl_tool or downloaded):
        for idx_seg, seg in enumerate(commands):
            seg_clauses = _extract_compound_clauses(seg)
            clauses_by_idx[idx_seg] = seg_clauses
            if seg_clauses and ">" not in seg:
                target = None
            else:
                target = _extract_download_target(seg) if has_dl_tool else None
                if target is None and has_dl_tool and seg_clauses:
                    target = _extract_compound_redirect_target(seg)
            if target is not None:
                downloaded.add(target)
            else:
                if has_dl_tool and seg_clauses:
                    _collect_compound_download_targets(seg, downloaded)
                if downloaded:
                    stages = _split_pipeline_stages(seg)
                    exec_target = _match_stage_executes_target(
                        stages, downloaded, allow_direct_exec=allow_direct_exec
                    )
                    if exec_target is not None:
                        hits.append(
                            (
                                "remote_exec_pipe_to_shell",
                                line_no,
                                f"download-then-exec {exec_target}",
                            )
                        )
                        matched_curl = True
                        break

    # 4. Non-pipe base64-decoded exec patterns (strictly O(n))
    if not matched_b64:
        shell_b64_hit = _find_shell_b64_non_pipe(clean)
        if shell_b64_hit is not None:
            hits.append(("base64_decoded_exec", line_no, shell_b64_hit))
            matched_b64 = True
        else:
            code_hit = _find_code_eval_b64(clean)
            if code_hit is not None:
                hits.append(("base64_decoded_exec", line_no, code_hit))
                matched_b64 = True

    # 5. Recurse into compound command clauses and embedded quoted/subshell fragments
    # Deduplicate across both loops so nested `({ ... })` never branches exponentially.
    # When nesting depth or line-length caps truncate a compound block that contains
    # a real download, a shell/interpreter, and a pipe/substitution/redirection, fail CLOSED.
    max_depth = 1 if len(fragment) > 4096 else 5
    seen_subs: set[str] = {fragment, clean}
    if not matched_curl or not matched_b64:
        for idx_seg, seg in enumerate(commands):
            seg_clauses = clauses_by_idx.get(idx_seg)
            if seg_clauses is None:
                seg_clauses = _extract_compound_clauses(seg)
            if not seg_clauses:
                continue
            if depth >= max_depth:
                if (
                    not matched_curl
                    and _stage_contains_curl_or_wget(seg)
                    and _stage_contains_shell_exec(seg)
                    and (
                        "|" in seg
                        or "$(" in seg
                        or "`" in seg
                        or "<(" in seg
                        or ">" in seg
                    )
                ):
                    hits.append(("remote_exec_pipe_to_shell", line_no, seg[:200]))
                    matched_curl = True
                if (
                    not matched_b64
                    and _has_b64_decode_stage(seg)
                    and _stage_contains_shell_exec(seg)
                    and ("|" in seg or "$(" in seg or "`" in seg or "<(" in seg)
                ):
                    hits.append(("base64_decoded_exec", line_no, seg[:200]))
                    matched_b64 = True
                continue
            for clause in seg_clauses:
                if clause in seen_subs:
                    continue
                seen_subs.add(clause)
                if not downloaded and not _has_exec_trigger(clause):
                    continue
                sub_hits, matched_curl, matched_b64 = _scan_fragment_for_exec(
                    clause,
                    line_no,
                    is_js_like=False,
                    downloaded=downloaded,
                    depth=depth + 1,
                    matched_curl=matched_curl,
                    matched_b64=matched_b64,
                    allow_direct_exec=True,
                )
                hits.extend(sub_hits)
                if matched_curl and matched_b64:
                    break
            if matched_curl and matched_b64:
                break

    nested_max_depth = 1 if len(fragment) > 4096 else 3
    if depth < nested_max_depth and (not matched_curl or not matched_b64):
        for sub, is_subshell in _extract_nested_fragments(fragment):
            if sub in seen_subs:
                continue
            seen_subs.add(sub)
            if not downloaded and not _has_exec_trigger(sub):
                continue
            sub_hits, matched_curl, matched_b64 = _scan_fragment_for_exec(
                sub,
                line_no,
                is_js_like=False,
                downloaded=downloaded,
                depth=depth + 1,
                matched_curl=matched_curl,
                matched_b64=matched_b64,
                allow_direct_exec=is_subshell,
            )
            hits.extend(sub_hits)
            if matched_curl and matched_b64:
                break

    return hits, matched_curl, matched_b64


def _collapse_shell_lines(text: str) -> list[tuple[int, str, bool, bool]]:
    """Collapse backslash/pipe/boolean continuations into logical lines for the
    multi-line compound-block tracker while identifying here-doc bodies on RAW
    lines BEFORE continuation joining so here-doc body lines ending in `|`,
    `&&`, or `\\` never merge onto the closing delimiter line.

    Persists `q_stack` (including `dq`, `$(`, `${`, `` ` ``) alongside
    `q_state` across lines so multi-line `"$(...)"` / `"${...}"` close cleanly.

    Returns `[(line_no, logical_line, is_heredoc_body, is_heredoc_end)]`."""
    raw_lines = text.splitlines()
    result: list[tuple[int, str, bool, bool]] = []
    buf: list[str] = []
    start_line = 1
    pending_heredocs: list[tuple[str, bool]] = []
    q_state: list[str] = [""]
    q_stack: list[str] = []

    for idx, line in enumerate(raw_lines, start=1):
        if pending_heredocs and not buf:
            delim, strip_tabs = pending_heredocs[0]
            candidate = (line.lstrip("\t") if strip_tabs else line).rstrip("\r\n")
            if candidate == delim:
                pending_heredocs.pop(0)
                result.append((idx, line, True, True))
            else:
                result.append((idx, line, True, False))
            continue

        if not buf:
            start_line = idx
        stripped = line.strip()
        rstripped = line.rstrip()
        if not q_state[0] and not stripped.startswith("#"):
            if rstripped.endswith("\\"):
                buf.append(rstripped[:-1] + " ")
                continue
            if (
                rstripped.endswith("|")
                or rstripped.endswith("|&")
                or rstripped.endswith("&&")
                or rstripped.endswith("||")
            ):
                buf.append(rstripped + " ")
                continue
        buf.append(line)
        logical = "".join(buf)
        buf = []
        result.append((start_line, logical, False, False))

        # Track here-docs and persistent quote/expansion stack on completed normal shell lines.
        prev_q = q_state[0]
        if (
            prev_q
            or q_stack
            or "'" in logical
            or '"' in logical
            or "`" in logical
            or "$(" in logical
            or "${" in logical
        ):
            for _ev in _iter_shell_events(
                logical, stack=q_stack, top_level_ops_only=True, quote_state=q_state
            ):
                pass
            if len(q_stack) > 128:
                del q_stack[128:]
        if "<<" in logical:
            pending_heredocs.extend(_extract_heredocs(logical, initial_quote=prev_q))

    if buf:
        result.append((start_line, "".join(buf), False, False))
    return result


def _scan_text_for_exec_patterns(
    text: str, *, is_js_like: bool = False, is_shell_like: bool = True
) -> list[tuple[str, int, str]]:
    """Return [(signal_id, line_no, snippet)] for every dangerous exec match.

    Pass 1 runs per-line scanning (`_scan_fragment_for_exec` +
    `_coarse_scan_line`) over `_collapse_continuations(text)` unconditionally so
    continuation/quote/here-doc heuristics can never regress single-line or
    multi-line continuation coverage relative to the baseline scanner.

    Pass 2 (shell/workflow surfaces only) runs multi-line compound-block
    tracking (`_update_multiline_compound_blocks`) over `_collapse_shell_lines`
    with raw-line here-doc isolation and persistent quote/`dq`/`$(`/`${` state.

    Known static single-pass limits:
    - Indirect shell function call graphs (e.g. `f() { ...; }; f | bash`).
    - Multi-line compound blocks nested inside multi-line quoted code
      (e.g. `bash -c '\\n{\\n...\\n} | bash\\n'`).
    - Here-doc headers whose command line continues across a trailing pipe
      directly into the first body line (e.g. `cat <<'EOF' |\\n...`)."""
    hits: list[tuple[str, int, str]] = []
    downloaded = _DownloadTargetIndex()
    matched_curl_lines: set[int] = set()
    matched_b64_lines: set[int] = set()

    # Pass 1: unconditional per-line scan over `_collapse_continuations`.
    for line_no, line in _collapse_continuations(text, is_js_like=is_js_like):
        stripped = line.strip()
        if not stripped or _is_comment_line(stripped, is_js_like=is_js_like):
            continue
        if not downloaded and not _has_exec_trigger(stripped):
            continue
        line_hits, mc, mb = _scan_fragment_for_exec(
            stripped,
            line_no,
            is_js_like=is_js_like,
            downloaded=downloaded,
            depth=0,
            matched_curl=False,
            matched_b64=False,
        )
        hits.extend(line_hits)
        if not mc or not mb:
            clean_for_coarse = (
                stripped if is_js_like else _strip_shell_comment(stripped).strip()
            )
            coarse_hits = _coarse_scan_line(
                clean_for_coarse,
                line_no,
                downloaded,
                matched_curl=mc,
                matched_b64=mb,
            )
            hits.extend(coarse_hits)
            for sig_id, _ln, _snip in coarse_hits:
                if sig_id == "remote_exec_pipe_to_shell":
                    mc = True
                elif sig_id == "base64_decoded_exec":
                    mb = True
        if mc:
            matched_curl_lines.add(line_no)
        if mb:
            matched_b64_lines.add(line_no)

    # Pass 2: multi-line compound-block tracker over raw-line-aware `_collapse_shell_lines`.
    # Every multi-line compound hit requires >=2 non-empty lines and a pipe (`|`)
    # or stdout redirect (`>`) somewhere in the text.
    if not (is_shell_like and not is_js_like):
        return hits
    if ("|" not in text and ">" not in text) or len(text.strip().splitlines()) < 2:
        return hits

    open_blocks: list[list[Any]] = []
    quote_state: list[str] = [""]
    hd_open_blocks: list[list[Any]] = []
    hd_quote_state: list[str] = [""]
    block_downloaded = _DownloadTargetIndex()

    for line_no, line, is_hd_body, is_hd_end in _collapse_shell_lines(text):
        if is_hd_end:
            hd_open_blocks.clear()
            hd_quote_state[0] = ""
            continue
        stripped = line.strip()
        if not stripped:
            continue
        is_comment = stripped.startswith("#")
        mc = line_no in matched_curl_lines
        mb = line_no in matched_b64_lines

        # If a prior multi-line compound redirect (e.g. `{\nCURL\n} > i.sh`)
        # registered a target in `block_downloaded`, check whether this line
        # executes that target.
        if block_downloaded and not mc and not is_comment:
            clean_exec = _strip_shell_comment(stripped).strip()
            if clean_exec:
                for seg in _split_shell_commands(clean_exec):
                    exec_t = _match_stage_executes_target(
                        _split_pipeline_stages(seg), block_downloaded
                    )
                    if exec_t is not None:
                        hits.append(
                            (
                                "remote_exec_pipe_to_shell",
                                line_no,
                                f"download-then-exec {exec_t}",
                            )
                        )
                        matched_curl_lines.add(line_no)
                        mc = True
                        break

        if is_hd_body:
            hd_in_q = bool(hd_quote_state[0])
            if not hd_in_q and is_comment:
                continue
            hd_clean = stripped if hd_in_q else _strip_shell_comment(stripped).strip()
            if hd_clean:
                ml_hits = _update_multiline_compound_blocks(
                    hd_clean,
                    line_no,
                    hd_open_blocks,
                    hd_quote_state,
                    block_downloaded,
                    matched_curl=mc,
                    matched_b64=mb,
                )
                for sig_id, ln, snip in ml_hits:
                    hits.append((sig_id, ln, snip))
                    if sig_id == "remote_exec_pipe_to_shell":
                        matched_curl_lines.add(ln)
                    elif sig_id == "base64_decoded_exec":
                        matched_b64_lines.add(ln)
        else:
            in_q = bool(quote_state[0])
            if not in_q and is_comment:
                continue
            block_clean = stripped if in_q else _strip_shell_comment(stripped).strip()
            if block_clean:
                ml_hits = _update_multiline_compound_blocks(
                    block_clean,
                    line_no,
                    open_blocks,
                    quote_state,
                    block_downloaded,
                    matched_curl=mc,
                    matched_b64=mb,
                )
                for sig_id, ln, snip in ml_hits:
                    hits.append((sig_id, ln, snip))
                    if sig_id == "remote_exec_pipe_to_shell":
                        matched_curl_lines.add(ln)
                    elif sig_id == "base64_decoded_exec":
                        matched_b64_lines.add(ln)
    return hits


def _extract_run_blocks(parsed: Any, *, composite: bool = False) -> list[str]:
    if not isinstance(parsed, dict):
        return []
    blocks: list[str] = []
    if composite:
        runs = parsed.get("runs")
        if isinstance(runs, dict):
            steps = runs.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if isinstance(step, dict) and isinstance(step.get("run"), str):
                        blocks.append(step["run"])
        return blocks

    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict):
        return []
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if isinstance(step, dict) and isinstance(step.get("run"), str):
                blocks.append(step["run"])
    return blocks


def signal_remote_exec_or_obfuscated_shell(change: FileChange) -> list[Finding]:
    """Block curl/wget piped to a shell/interpreter, download-then-execute,
    or base64-decoded execution newly introduced in workflows, composite
    actions, or repository scripts."""
    if change.head_content is None:
        return []
    composite = is_composite_action(change.path)
    yaml_surface = is_workflow(change.path) or composite
    if not (yaml_surface or is_script(change.path)):
        return []

    suffix = PurePosixPath(change.path).suffix.lower()
    is_js_like = suffix in _JS_EXTENSIONS
    is_shell_like = yaml_surface or suffix not in _NON_SHELL_SCRIPT_EXTENSIONS

    if yaml_surface:
        head_hits: list[tuple[str, int | None, str]] = []
        for block in _extract_run_blocks(
            _parse_workflow(change.head_content), composite=composite
        ):
            for sig_id, _rel_line, snippet in _scan_text_for_exec_patterns(
                block, is_js_like=False, is_shell_like=True
            ):
                head_hits.append(
                    (sig_id, _find_line_in(change.head_content, snippet.split()[0]), snippet)
                )
        base_counter: Counter[tuple[str, str]] = Counter()
        for block in _extract_run_blocks(
            _parse_workflow(change.base_content), composite=composite
        ):
            for sig_id, _rel_line, snippet in _scan_text_for_exec_patterns(
                block, is_js_like=False, is_shell_like=True
            ):
                base_counter[(sig_id, snippet)] += 1
    else:
        head_hits = [
            (sig_id, line_no, snippet)
            for sig_id, line_no, snippet in _scan_text_for_exec_patterns(
                change.head_content,
                is_js_like=is_js_like,
                is_shell_like=is_shell_like,
            )
        ]
        base_counter = Counter()
        if change.base_content is not None:
            for sig_id, _line_no, snippet in _scan_text_for_exec_patterns(
                change.base_content,
                is_js_like=is_js_like,
                is_shell_like=is_shell_like,
            ):
                base_counter[(sig_id, snippet)] += 1

    findings: list[Finding] = []
    for sig_id, line_no, snippet in head_hits:
        key = (sig_id, snippet)
        if base_counter[key] > 0:
            base_counter[key] -= 1
            continue
        if sig_id == "remote_exec_pipe_to_shell":
            msg = (
                f"Remote script download piped or executed directly via shell/interpreter "
                f"(matched: {snippet!r})."
            )
            rem = (
                "Download pinned artifacts, verify SHA-256 checksums against a "
                "committed lockfile, or use pinned package dependencies instead of "
                "piping or directly executing downloaded scripts."
            )
        else:
            msg = f"Base64-decoded payload executed directly (matched: {snippet!r})."
            rem = (
                "Remove obfuscated base64 execution and commit clear, auditable "
                "source or scripts."
            )
        findings.append(
            Finding(
                path=change.path,
                line=line_no,
                severity="block",
                signal_id=sig_id,
                message=msg,
                remediation=rem,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 6. package.json (incl. Bun trustedDependencies / catalogs) & bunfig.toml
# ---------------------------------------------------------------------------

_LIFECYCLE_HOOKS = frozenset(
    {
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "preprepare",
        "postprepare",
        "prepublish",
        "prepublishOnly",
        "prepack",
        "postpack",
    }
)

_DEP_SECTIONS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
    "overrides",
    "resolutions",
)

_PINNED_SHA_SUFFIX_RE = re.compile(r"#[0-9a-fA-F]{40}$")
_BARE_GITHUB_SHORTHAND_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#[^\s]+)?$"
)


def _is_unpinned_git_or_url_spec(spec: str) -> str | None:
    """Return a reason string if a package.json dependency spec is an unpinned
    URL, git, SSH, gist, or file reference, else None."""
    value = spec.strip()
    lower = value.lower()
    if lower.startswith(("http://", "https://")):
        return "mutable HTTP/HTTPS URL dependency"
    if lower.startswith("git://"):
        return "unencrypted git:// protocol dependency"
    if lower.startswith("gist:"):
        return "mutable GitHub Gist dependency"
    if lower.startswith("file:"):
        return "local file: path dependency"
    if lower.startswith(
        (
            "git+http://",
            "git+https://",
            "git+ssh://",
            "git+file://",
            "ssh://",
            "git@",
            "github:",
            "gitlab:",
            "bitbucket:",
        )
    ):
        if not _PINNED_SHA_SUFFIX_RE.search(value):
            return "git/SSH dependency not pinned to a 40-character commit SHA"
        return None
    if _BARE_GITHUB_SHORTHAND_RE.match(value):
        if not _PINNED_SHA_SUFFIX_RE.search(value):
            return "GitHub shorthand dependency not pinned to a 40-character commit SHA"
    return None


def _collect_dep_specs(parsed: Any) -> dict[tuple[str, str], str]:
    specs: dict[tuple[str, str], str] = {}
    if not isinstance(parsed, dict):
        return specs

    def walk(section: str, prefix: str, node: Any) -> None:
        if not isinstance(node, dict):
            return
        for key, val in node.items():
            full_key = f"{prefix}>{key}" if prefix else key
            if isinstance(val, str):
                specs[(section, full_key)] = val
            elif isinstance(val, dict):
                walk(section, full_key, val)

    for section in _DEP_SECTIONS:
        walk(section, "", parsed.get(section))

    # Bun / pnpm workspace catalogs
    workspaces = parsed.get("workspaces")
    if isinstance(workspaces, dict):
        walk("workspaces.catalog", "", workspaces.get("catalog"))
        catalogs = workspaces.get("catalogs")
        if isinstance(catalogs, dict):
            for cat_name, cat_map in catalogs.items():
                walk(f"workspaces.catalogs.{cat_name}", "", cat_map)
    walk("catalog", "", parsed.get("catalog"))
    top_catalogs = parsed.get("catalogs")
    if isinstance(top_catalogs, dict):
        for cat_name, cat_map in top_catalogs.items():
            walk(f"catalogs.{cat_name}", "", cat_map)

    return specs


def signal_package_json_supply_chain(change: FileChange) -> list[Finding]:
    """Block newly added or modified npm/bun lifecycle hooks, Bun
    trustedDependencies, and unpinned git/URL/SSH/gist/file dependencies
    (including workspaces.catalog) in package.json."""
    if not is_package_json(change.path) or change.head_content is None:
        return []

    try:
        head = json.loads(change.head_content)
    except json.JSONDecodeError as exc:
        return [
            Finding(
                path=change.path,
                line=exc.lineno,
                severity="block",
                signal_id="package_json_invalid",
                message=f"package.json is not valid JSON: {exc.msg}",
                remediation="Fix the JSON syntax error in package.json.",
            )
        ]

    base: Any = None
    if change.base_content is not None:
        try:
            base = json.loads(change.base_content)
        except json.JSONDecodeError:
            base = None

    findings: list[Finding] = []

    # 1. Lifecycle hooks
    head_scripts = head.get("scripts") if isinstance(head, dict) else None
    base_scripts = base.get("scripts") if isinstance(base, dict) else None
    if isinstance(head_scripts, dict):
        for hook, cmd in sorted(head_scripts.items()):
            if hook not in _LIFECYCLE_HOOKS:
                continue
            prev_cmd = base_scripts.get(hook) if isinstance(base_scripts, dict) else None
            if prev_cmd == cmd:
                continue
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, f'"{hook}"'),
                    severity="block",
                    signal_id="package_json_lifecycle_hook",
                    message=(
                        f"npm/bun lifecycle hook {hook!r} added or modified "
                        f"({cmd!r}). Lifecycle hooks execute automatically on install."
                    ),
                    remediation=(
                        "Remove the install/prepare lifecycle hook and run explicit "
                        "build or verification scripts via package.json scripts instead."
                    ),
                )
            )

    # 2. Bun trustedDependencies (permits dependency lifecycle scripts on install)
    head_trusted = head.get("trustedDependencies") if isinstance(head, dict) else None
    base_trusted = base.get("trustedDependencies") if isinstance(base, dict) else None
    if head_trusted is not None and head_trusted != base_trusted:
        base_set = set(base_trusted) if isinstance(base_trusted, list) else set()
        if isinstance(head_trusted, list):
            new_entries = [x for x in head_trusted if x not in base_set]
        else:
            new_entries = [head_trusted]
        if new_entries:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, "trustedDependencies"),
                    severity="block",
                    signal_id="package_json_trusted_dependencies",
                    message=(
                        f"Bun `trustedDependencies` adds {new_entries!r}, allowing "
                        "those packages to run arbitrary install-time lifecycle scripts."
                    ),
                    remediation=(
                        "Remove `trustedDependencies` additions unless reviewed and "
                        "approved out-of-band by @ghstparticle/maintainers."
                    ),
                )
            )

    # 3. Unpinned git / URL / SSH / gist / file dependencies (incl. catalogs)
    head_deps = _collect_dep_specs(head)
    base_deps = _collect_dep_specs(base)
    for (section, pkg), spec in sorted(head_deps.items()):
        if base_deps.get((section, pkg)) == spec:
            continue
        reason = _is_unpinned_git_or_url_spec(spec)
        if reason is not None:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, spec),
                    severity="block",
                    signal_id="package_json_unpinned_dep",
                    message=(
                        f"Dependency {pkg!r} in {section} uses an unpinned source "
                        f"({spec!r}: {reason})."
                    ),
                    remediation=(
                        "Use a pinned registry version (and frozen bun.lock) or, if a "
                        "git dependency is unavoidable, pin `git+https://...#<40-hex-sha>`."
                    ),
                )
            )

    return findings


def _find_preload_values(node: Any, prefix: str = "") -> dict[str, Any]:
    found: dict[str, Any] = {}
    if not isinstance(node, dict):
        return found
    for k, v in node.items():
        key_path = f"{prefix}.{k}" if prefix else k
        if k == "preload":
            found[key_path] = v
        elif isinstance(v, dict):
            found.update(_find_preload_values(v, key_path))
    return found


def signal_bunfig_supply_chain(change: FileChange) -> list[Finding]:
    """Block Bun preload scripts and install registry/scope overrides in bunfig.toml."""
    if not is_bunfig(change.path) or change.head_content is None:
        return []

    try:
        head = tomllib.loads(change.head_content)
    except tomllib.TOMLDecodeError as exc:
        return [
            Finding(
                path=change.path,
                line=1,
                severity="block",
                signal_id="bunfig_invalid",
                message=f"bunfig.toml failed to parse: {exc}",
                remediation="Fix the TOML syntax error in bunfig.toml.",
            )
        ]

    base: dict[str, Any] = {}
    if change.base_content is not None:
        try:
            parsed_base = tomllib.loads(change.base_content)
            if isinstance(parsed_base, dict):
                base = parsed_base
        except tomllib.TOMLDecodeError:
            base = {}

    findings: list[Finding] = []

    # 1. Preload scripts anywhere in bunfig.toml
    head_preloads = _find_preload_values(head)
    base_preloads = _find_preload_values(base)
    for key_path, val in sorted(head_preloads.items()):
        if base_preloads.get(key_path) != val:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, "preload"),
                    severity="block",
                    signal_id="bunfig_preload_script",
                    message=(
                        f"bunfig.toml sets `{key_path}` ({val!r}), which executes "
                        "arbitrary code on every Bun invocation."
                    ),
                    remediation="Remove `preload` from bunfig.toml.",
                )
            )

    # 2. Registry / scope / install overrides
    head_install = head.get("install") if isinstance(head.get("install"), dict) else {}
    base_install = base.get("install") if isinstance(base.get("install"), dict) else {}
    for key in ("registry", "scopes", "cafile", "prefer", "exact", "lifecycle"):
        if head_install.get(key) is not None and head_install.get(key) != base_install.get(key):
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, key),
                    severity="block",
                    signal_id="bunfig_registry_override",
                    message=(
                        f"bunfig.toml modifies `[install].{key}` "
                        f"({head_install.get(key)!r}), which can redirect package "
                        "resolution or alter install integrity."
                    ),
                    remediation="Remove `[install]` registry/scope overrides from bunfig.toml.",
                )
            )

    return findings


_NPMRC_BENIGN_ALLOWLIST = frozenset(
    {
        "engine-strict",
        "save-exact",
        "fund",
        "audit",
        "loglevel",
        "progress",
    }
)


def _normalize_npmrc_key(raw_key: str) -> str:
    """Normalize an INI-style .npmrc key: strip BOM, whitespace, outer matching
    single/double quotes, and trailing array suffix `[]`, then lowercase."""
    k = raw_key.lstrip("\ufeff").strip()
    while len(k) >= 2 and k[0] == k[-1] and k[0] in ("'", '"'):
        k = k[1:-1].strip()
    if k.endswith("[]"):
        k = k[:-2].strip()
    return k.lower()


def _parse_npmrc(content: str | None) -> list[tuple[int, str, str, bool]]:
    """Parse an INI-like .npmrc file into
    [(line_no, normalized_key, raw_value, has_equals)], stripping UTF-8 BOM,
    unquoting keys, and preserving duplicate directives."""
    entries: list[tuple[int, str, str, bool]] = []
    if not content:
        return entries
    cleaned = content.lstrip("\ufeff")
    for line_no, raw_line in enumerate(cleaned.splitlines(), start=1):
        stripped = raw_line.lstrip("\ufeff").strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        has_equals = "=" in stripped
        if has_equals:
            raw_key, raw_val = stripped.split("=", 1)
        else:
            raw_key, raw_val = stripped, ""
        norm_key = _normalize_npmrc_key(raw_key)
        if not norm_key:
            continue
        entries.append((line_no, norm_key, raw_val.strip(), has_equals))
    return entries


_NPMRC_KNOWN_DISPLAY_KEYS = frozenset(
    {
        "registry",
        "cafile",
        "ca",
        "cert",
        "certfile",
        "key",
        "keyfile",
        "proxy",
        "https-proxy",
        "http-proxy",
        "noproxy",
        "strict-ssl",
        "script-shell",
        "onload-script",
        "init-module",
        "node-options",
        "ignore-scripts",
        "always-auth",
        "userconfig",
        "globalconfig",
        "git",
        "shell",
        "_authtoken",
        "_auth",
        "_password",
        "username",
        "password",
    }
)


def _safe_npmrc_label(norm_key: str, *, has_equals: bool) -> str:
    """Return a safe annotation label for an .npmrc directive. Prints `norm_key`
    only when it is in a fixed known-key set on a line with `=`; all other keys
    (including malformed credential or base64-token lines) print a fixed label."""
    if not has_equals or norm_key not in _NPMRC_KNOWN_DISPLAY_KEYS:
        return "unrecognized .npmrc directive"
    return norm_key


def signal_npmrc_supply_chain(change: FileChange) -> list[Finding]:
    """Fail-closed allowlist-first guard for .npmrc files anywhere in the repo.

    Only a tiny set of harmless formatting/UX keys passes silently; every other
    directive (registry overrides, scoped registries, auth tokens, TLS/proxy
    overrides, init-module, node-options, shell, git, globalconfig, userconfig,
    ignore-scripts, ca[], etc.) hard-blocks. Never echoes directive values or
    unrecognized/malformed keys so embedded credentials can never leak into CI
    annotations."""
    if not is_npmrc(change.path) or change.head_content is None:
        return []

    head_entries = _parse_npmrc(change.head_content)
    base_counter: Counter[tuple[str, str, bool]] = Counter(
        (norm_key, val, has_eq)
        for _ln, norm_key, val, has_eq in _parse_npmrc(change.base_content)
    )

    findings: list[Finding] = []
    for line_no, norm_key, val, has_eq in head_entries:
        triple = (norm_key, val, has_eq)
        if base_counter[triple] > 0:
            base_counter[triple] -= 1
            continue

        if has_eq and norm_key in _NPMRC_BENIGN_ALLOWLIST:
            continue

        label = _safe_npmrc_label(norm_key, has_equals=has_eq)
        if has_eq and (norm_key == "registry" or norm_key.endswith(":registry")):
            findings.append(
                Finding(
                    path=change.path,
                    line=line_no,
                    severity="block",
                    signal_id="npmrc_registry_override",
                    message=(
                        f".npmrc sets registry override key `{label}`, which can "
                        "redirect package resolution away from the default registry."
                    ),
                    remediation="Remove registry overrides from committed .npmrc files.",
                )
            )
            continue

        findings.append(
            Finding(
                path=change.path,
                line=line_no,
                severity="block",
                signal_id="npmrc_disallowed_directive",
                message=(
                    f".npmrc sets non-allowlisted directive `{label}` "
                    "(only benign UX/locking directives are permitted)."
                ),
                remediation=(
                    "Remove auth tokens, TLS/proxy overrides, execution hooks, and "
                    "non-allowlisted directives from committed .npmrc files."
                ),
            )
        )

    return findings


def signal_foreign_lockfile(change: FileChange) -> list[Finding]:
    """Block adding or modifying binary `bun.lockb` or foreign lockfiles
    (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`)."""
    if not is_foreign_or_binary_lockfile(change.path) or change.head_content is None:
        return []
    return [
        Finding(
            path=change.path,
            line=1,
            severity="block",
            signal_id="foreign_or_binary_lockfile",
            message=(
                f"PR adds or modifies binary or foreign lockfile {change.path!r}. "
                "Only the auditable text bun.lock is permitted."
            ),
            remediation="Remove the binary or foreign lockfile and use frozen text bun.lock.",
        )
    ]


_SRI_INTEGRITY_RE = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]{32,}$")

_PLAIN_SEMVER_RE = re.compile(
    r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _json_loads_strict(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_no_duplicate_object_pairs)


def extract_package_json_npm_aliases(content: str | None) -> frozenset[tuple[str, str]]:
    """Extract declared `(alias_name, target_pkg_name)` pairs from `npm:`
    dependencies in package.json so intentional aliases in bun.lock are permitted."""
    if not content:
        return frozenset()
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        return frozenset()
    aliases: set[tuple[str, str]] = set()
    for (_section, pkg), spec in _collect_dep_specs(parsed).items():
        val = spec.strip()
        if not val.lower().startswith("npm:"):
            continue
        alias_name = pkg.split(">")[-1]
        target_spec = val[4:]
        target_pkg, _ver = _split_bun_lock_spec(target_spec)
        if alias_name and target_pkg:
            aliases.add((alias_name, target_pkg))
    return frozenset(aliases)


def extract_package_json_declared_specs(
    content: str | None,
) -> frozenset[tuple[str, str]]:
    """Extract declared `(package_name, raw_spec)` pairs from package.json so
    non-semver lockfile sources (e.g. declared workspace/pinned-git specs) are
    only permitted when explicitly declared in package.json at HEAD."""
    if not content:
        return frozenset()
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        return frozenset()
    declared: set[tuple[str, str]] = set()
    for (_section, pkg), spec in _collect_dep_specs(parsed).items():
        pkg_name = pkg.split(">")[-1]
        val = spec.strip()
        if pkg_name and val:
            declared.add((pkg_name, val))
    return frozenset(declared)


def _bun_lock_key_pkg_name(pkg_key: str) -> str:
    """Return the final package name segment from a bun.lock packages key
    (e.g. `@cloudflare/workers-utils/chalk` -> `chalk`, `parent/@scope/x` -> `@scope/x`)."""
    parts = pkg_key.split("/")
    if len(parts) >= 2 and parts[-2].startswith("@"):
        return f"{parts[-2]}/{parts[-1]}"
    return parts[-1]


def _redact_url_userinfo(url: str) -> str:
    """Redact `user:pass@` credentials from any URL before emitting it in
    annotations, failing safely on malformed ports."""
    stripped = url.strip()
    try:
        parsed = urlparse(stripped)
        port_val = parsed.port
    except ValueError:
        return re.sub(
            r"(^[A-Za-z][A-Za-z0-9+.-]*://|//)[^/\s@]+@",
            r"\1<redacted>@",
            stripped,
        )
    if parsed.username is None and parsed.password is None:
        return url
    host = parsed.hostname or ""
    port = f":{port_val}" if port_val is not None else ""
    return parsed._replace(netloc=f"<redacted>@{host}{port}").geturl()


def _redact_bun_lock_spec(spec: str) -> str:
    pkg_name, res = _split_bun_lock_spec(spec)
    if "://" in res:
        return f"{pkg_name}@{_redact_url_userinfo(res)}"
    return spec


def _is_valid_npm_registry_url(url: str, pkg_name: str, version: str) -> bool:
    """Validate that a registry URL targets `https://registry.npmjs.org` AND,
    if a tarball path is present, strictly matches `/<pkg>/-/<unscoped>-<ver>.tgz`."""
    try:
        parsed = urlparse(url.strip())
        port = parsed.port
    except ValueError:
        return False
    if (
        parsed.scheme.lower() != "https"
        or (parsed.hostname or "").lower() != "registry.npmjs.org"
        or port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        return False
    if parsed.path in ("", "/"):
        return True
    if not pkg_name or not version:
        return False
    unscoped = pkg_name.split("/", 1)[1] if pkg_name.startswith("@") and "/" in pkg_name else pkg_name
    expected_paths = {f"/{pkg_name}/-/{unscoped}-{version}.tgz"}
    if pkg_name.startswith("@") and "/" in pkg_name:
        encoded_lower = pkg_name.replace("/", "%2f")
        encoded_upper = pkg_name.replace("/", "%2F")
        expected_paths.add(f"/{encoded_lower}/-/{unscoped}-{version}.tgz")
        expected_paths.add(f"/{encoded_upper}/-/{unscoped}-{version}.tgz")
    return parsed.path in expected_paths


def _split_bun_lock_spec(spec: str) -> tuple[str, str]:
    if spec.startswith("@"):
        idx = spec.find("@", 1)
    else:
        idx = spec.find("@")
    if idx == -1:
        return spec, ""
    return spec[:idx], spec[idx + 1 :]


def _extract_bun_lock_entry(entry: Any) -> tuple[str, str, str] | None:
    """Return (spec, registry_url, integrity) for a bun.lock packages entry."""
    if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
        return None
    spec = entry[0].strip()
    reg_url = entry[1].strip() if len(entry) >= 2 and isinstance(entry[1], str) else ""
    if len(entry) >= 4 and isinstance(entry[3], str):
        integrity = entry[3].strip()
    elif len(entry) >= 3 and isinstance(entry[2], str):
        integrity = entry[2].strip()
    else:
        integrity = ""
    return spec, reg_url, integrity


def signal_bun_lock_supply_chain(change: FileChange) -> list[Finding]:
    """Fail-closed supply-chain guard for bun.lock (JSONC lockfile).

    Blocks:
      - deleting or relocating bun.lock
      - disallowed line separators (bare CR, U+2028, U+2029) or duplicate JSON keys
      - malformed JSONC or missing/non-object `packages`
      - non-default registry/tarball URLs or mismatched npmjs tarball paths
      - package key vs. spec name mismatches (unless declared as an `npm:` alias)
      - missing/invalid SRI integrity on any registry package entry
      - integrity hash swaps or removals when package version is unchanged"""
    if not is_bun_lock(change.path):
        return []

    if change.head_content is None:
        if change.base_content is not None:
            return [
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="bun_lock_deleted",
                    message=(
                        f"Lockfile {change.path!r} was deleted or renamed out of scope. "
                        "Deleting bun.lock allows unpinned dependency installation."
                    ),
                    remediation="Keep bun.lock committed and frozen.",
                )
            ]
        return []

    if (
        "\u2028" in change.head_content
        or "\u2029" in change.head_content
        or re.search(r"\r(?!\n)", change.head_content)
    ):
        return [
            Finding(
                path=change.path,
                line=1,
                severity="block",
                signal_id="bun_lock_invalid",
                message=(
                    "bun.lock contains disallowed line separator (bare CR, U+2028, "
                    "or U+2029), which can desynchronize JSONC comment parsing."
                ),
                remediation="Normalize bun.lock line endings to LF with `bun install`.",
            )
        ]

    try:
        head = _json_loads_strict(_strip_jsonc(change.head_content))
    except (json.JSONDecodeError, ValueError) as exc:
        return [
            Finding(
                path=change.path,
                line=1,
                severity="block",
                signal_id="bun_lock_invalid",
                message=f"bun.lock failed strict JSONC validation: {exc}",
                remediation="Regenerate a valid bun.lock without duplicate keys via `bun install`.",
            )
        ]

    if not isinstance(head, dict):
        return [
            Finding(
                path=change.path,
                line=1,
                severity="block",
                signal_id="bun_lock_invalid",
                message="bun.lock top-level document must be a JSON object.",
                remediation="Regenerate a valid bun.lock with `bun install`.",
            )
        ]

    head_packages = head.get("packages")
    if not isinstance(head_packages, dict):
        return [
            Finding(
                path=change.path,
                line=_find_line_in(change.head_content, '"packages"') or 1,
                severity="block",
                signal_id="bun_lock_invalid",
                message="bun.lock must contain a `packages` JSON object.",
                remediation="Regenerate a valid bun.lock with `bun install`.",
            )
        ]

    base_packages: dict[str, Any] = {}
    if change.base_content is not None:
        try:
            parsed_base = json.loads(_strip_jsonc(change.base_content))
            if isinstance(parsed_base, dict) and isinstance(
                parsed_base.get("packages"), dict
            ):
                base_packages = parsed_base["packages"]
        except (json.JSONDecodeError, ValueError):
            base_packages = {}

    base_by_key: dict[str, tuple[str, str, str]] = {}
    base_integrity_by_spec: dict[str, set[str]] = {}
    for b_key, b_raw in base_packages.items():
        b_extracted = _extract_bun_lock_entry(b_raw)
        if b_extracted is None:
            continue
        b_spec, _b_url, b_int = b_extracted
        base_by_key[b_key] = b_extracted
        if b_spec and b_int:
            base_integrity_by_spec.setdefault(b_spec, set()).add(b_int)

    findings: list[Finding] = []
    for pkg_key, raw_entry in sorted(head_packages.items()):
        if base_packages.get(pkg_key) == raw_entry:
            continue

        extracted = _extract_bun_lock_entry(raw_entry)
        if extracted is None:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, f'"{pkg_key}"') or 1,
                    severity="block",
                    signal_id="bun_lock_invalid",
                    message=(
                        f"bun.lock entry for {pkg_key!r} has an unexpected structure."
                    ),
                    remediation="Regenerate a valid bun.lock with `bun install`.",
                )
            )
            continue

        spec, reg_url, integrity = extracted
        spec_pkg, version_or_res = _split_bun_lock_spec(spec)
        key_pkg = _bun_lock_key_pkg_name(pkg_key)
        line = _find_line_in(change.head_content, f'"{pkg_key}"') or 1
        is_plain_semver = bool(_PLAIN_SEMVER_RE.match(version_or_res))

        # 1. Package key vs. resolved package name match (unless declared npm: alias)
        if key_pkg != spec_pkg and (key_pkg, spec_pkg) not in change.declared_npm_aliases:
            prev = base_by_key.get(pkg_key)
            prev_spec_pkg = _split_bun_lock_spec(prev[0])[0] if prev is not None else None
            if prev_spec_pkg != spec_pkg:
                findings.append(
                    Finding(
                        path=change.path,
                        line=line,
                        severity="block",
                        signal_id="bun_lock_package_name_mismatch",
                        message=(
                            f"bun.lock key {pkg_key!r} (package {key_pkg!r}) resolves "
                            f"to mismatched package {spec_pkg!r} ({spec!r}) without a "
                            "declared `npm:` alias in package.json."
                        ),
                        remediation=(
                            "Ensure lockfile package keys match their resolved package "
                            "names, or declare an explicit `npm:` alias in package.json."
                        ),
                    )
                )

        # 2. Strict semver-only source allowlist: any non-semver resolution
        # (github:, git+https:, ./evil.tgz, evil.tgz, file:, workspace:, link:,
        # http(s)://, etc.) must block unless explicitly declared in package.json.
        if not is_plain_semver:
            is_declared = (key_pkg, version_or_res) in change.declared_package_specs or (
                spec_pkg,
                version_or_res,
            ) in change.declared_package_specs
            if not is_declared:
                prev = base_by_key.get(pkg_key)
                if prev is None or prev[0] != spec:
                    findings.append(
                        Finding(
                            path=change.path,
                            line=line,
                            severity="block",
                            signal_id="bun_lock_non_registry_source",
                            message=(
                                f"bun.lock package {pkg_key!r} resolves to non-semver "
                                f"source {_redact_bun_lock_spec(spec)!r} not explicitly declared in package.json."
                            ),
                            remediation=(
                                "Resolve packages to plain semver versions from "
                                "https://registry.npmjs.org with valid SRI integrity."
                            ),
                        )
                    )
            continue

        # 3. Explicit registry / tarball URL override in entry[1]
        if reg_url and not _is_valid_npm_registry_url(reg_url, spec_pkg, version_or_res):
            prev = base_by_key.get(pkg_key)
            if prev is None or prev[1] != reg_url:
                findings.append(
                    Finding(
                        path=change.path,
                        line=line,
                        severity="block",
                        signal_id="bun_lock_non_default_registry",
                        message=(
                            f"bun.lock package {pkg_key!r} ({spec!r}) resolves from "
                            f"non-default or mismatched tarball URL {_redact_url_userinfo(reg_url)!r}."
                        ),
                        remediation=(
                            "Resolve packages from https://registry.npmjs.org matching "
                            "the exact package name and version."
                        ),
                    )
                )

        # 4. Integrity hash swap or removal for an unchanged package version,
        # plus mandatory valid SRI integrity on every semver registry entry
        prev_integrities = base_integrity_by_spec.get(spec)
        if prev_integrities is not None and (
            not integrity or integrity not in prev_integrities
        ):
            findings.append(
                Finding(
                    path=change.path,
                    line=line,
                    severity="block",
                    signal_id="bun_lock_integrity_changed",
                    message=(
                        f"bun.lock integrity hash changed or was removed for unchanged "
                        f"package version {spec!r} (key {pkg_key!r})."
                    ),
                    remediation=(
                        "Investigate any integrity hash change for an unchanged version; "
                        "do not accept silent tarball/integrity swaps in bun.lock."
                    ),
                )
            )
        elif not integrity or not _SRI_INTEGRITY_RE.match(integrity):
            findings.append(
                Finding(
                    path=change.path,
                    line=line,
                    severity="block",
                    signal_id="bun_lock_missing_integrity",
                    message=(
                        f"bun.lock registry package {pkg_key!r} ({spec!r}) is missing "
                        "a valid SRI integrity hash (sha256/sha384/sha512)."
                    ),
                    remediation=(
                        "Ensure every registry entry in bun.lock carries a valid SRI "
                        "integrity digest generated by `bun install`."
                    ),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# 7. Cloudflare Wrangler allowlist guard
# ---------------------------------------------------------------------------

_WRANGLER_BENIGN_ALLOWLIST = frozenset({"$schema", "compatibility_date"})

_WRANGLER_SECURITY_VARS = frozenset(
    {
        "TRUSTED_OWNER_ROOTS",
        "TRUSTED_DELEGATION_ROOTS",
        "TRUSTED_SERVICE_DIDS",
        "ALLOWED_MAILBOXES",
        "DIRECTORY_URL",
    }
)

_WRANGLER_HIGH_RISK_KEYS = frozenset(
    {
        "streaming_tail_consumers",
        "tail_consumers",
        "logpush",
        "unsafe",
        "compatibility_flags",
    }
)

_WRANGLER_INGRESS_BLOCK_KEYS = frozenset(
    {
        "name",
        "main",
        "routes",
        "route",
        "zone_id",
        "zone_name",
        "custom_domain",
        "send_email",
        "services",
        "d1_databases",
        "durable_objects",
        "r2_buckets",
        "kv_namespaces",
        "queues",
        "migrations",
        "compatibility_flags",
        "hyperdrive",
        "vectorize",
        "ai",
        "browser",
        "mtls_certificates",
        "dispatch_namespaces",
        "analytics_engine_datasets",
        "workflows",
        "ratelimits",
        "secrets_store_secrets",
        "assets",
        "pipelines",
        "containers",
        "images",
        "worker_loaders",
        "vpc_services",
        "alias",
    }
)


def _strip_jsonc(raw: str) -> str:
    """Strip // and /* ... */ comments and trailing commas from JSONC while
    tracking string-literal state so string values containing '//', '/*',
    ',}', or ',]' are never corrupted. Raises ValueError on unterminated
    block comments."""
    no_comments_chars: list[str] = []
    i = 0
    n = len(raw)
    in_string = False
    escape = False
    while i < n:
        ch = raw[i]
        if in_string:
            no_comments_chars.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            no_comments_chars.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\n", "\r", "\u2028", "\u2029"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            closed = False
            while i + 1 < n:
                if raw[i] == "*" and raw[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if raw[i] == "\n":
                    no_comments_chars.append("\n")
                i += 1
            if not closed:
                raise ValueError("unterminated block comment")
            continue
        no_comments_chars.append(ch)
        i += 1

    no_comments = "".join(no_comments_chars)

    # Pass 2: strip trailing commas before '}' or ']' strictly outside strings.
    out: list[str] = []
    i = 0
    m = len(no_comments)
    in_string = False
    escape = False
    while i < m:
        ch = no_comments[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and no_comments[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < m and no_comments[j] in ("}", "]"):
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_wrangler(
    path: str, content: str | None
) -> tuple[dict[str, Any] | None, str | None]:
    if content is None:
        return None, None
    try:
        if path.endswith(".toml"):
            parsed = tomllib.loads(content)
        elif path.endswith(".json"):
            parsed = json.loads(content)
        else:
            parsed = json.loads(_strip_jsonc(content))
    except (tomllib.TOMLDecodeError, json.JSONDecodeError, ValueError) as exc:
        return None, str(exc)
    if not isinstance(parsed, dict):
        return None, "top-level Wrangler config must be an object/table"
    return parsed, None


def _wrangler_scopes(parsed: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Return {'root': root_table, 'env.<name>': env_table, ...}."""
    if not isinstance(parsed, dict):
        return {}
    scopes: dict[str, dict[str, Any]] = {"root": parsed}
    env_block = parsed.get("env")
    if isinstance(env_block, dict):
        for env_name, env_table in env_block.items():
            if isinstance(env_table, dict):
                scopes[f"env.{env_name}"] = env_table
    return scopes


def signal_wrangler_config(change: FileChange) -> list[Finding]:
    """Allowlist-based Wrangler configuration guard.

    Only `$schema` and `compatibility_date` pass silently.
    Hard-blocks:
      - deleted or unparseable Wrangler config
      - committed `account_id`
      - missing or non-false `workers_dev` / `preview_urls`
      - `[build]` command changes
      - security-critical `[vars]` (`TRUSTED_OWNER_ROOTS`, `TRUSTED_DELEGATION_ROOTS`,
        `TRUSTED_SERVICE_DIDS`, `ALLOWED_MAILBOXES`, `DIRECTORY_URL`)
      - any ingress isolate boundary/identity change (`main`, `name`, routes,
        bindings, `send_email`, etc.)
      - high-risk settings (`streaming_tail_consumers`, `tail_consumers`,
        `logpush`, `unsafe`, `compatibility_flags`)
    Emits `advise` (promoted to `block` under `--strict`) for all other
    non-allowlisted key changes so reviewers get a loud signal without
    routine admin-bypass fatigue."""
    if not is_wrangler_config(change.path):
        return []

    # 1. Deleted Wrangler config -> hard block (also catches rename-out-of-scope)
    if change.head_content is None:
        if change.base_content is not None:
            return [
                Finding(
                    path=change.path,
                    line=1,
                    severity="block",
                    signal_id="wrangler_config_deleted",
                    message=(
                        f"Wrangler configuration {change.path!r} was deleted or "
                        "renamed out of scope."
                    ),
                    remediation=(
                        "Do not delete or relocate committed Wrangler configs without "
                        "explicit @ghstparticle/maintainers review."
                    ),
                )
            ]
        return []

    head, err = _parse_wrangler(change.path, change.head_content)
    if err is not None or head is None:
        return [
            Finding(
                path=change.path,
                line=1,
                severity="block",
                signal_id="wrangler_config_invalid",
                message=f"Wrangler configuration failed to parse: {err}",
                remediation="Fix the syntax error in the Wrangler configuration file.",
            )
        ]

    base, _base_err = _parse_wrangler(change.path, change.base_content)
    head_scopes = _wrangler_scopes(head)
    base_scopes = _wrangler_scopes(base)
    all_scope_names = sorted(set(head_scopes) | set(base_scopes))

    is_ingress = (
        "ingress" in PurePosixPath(change.path).name.lower()
        or (isinstance(base, dict) and base.get("name") == "mmv2-ingress")
        or head.get("name") == "mmv2-ingress"
    )

    findings: list[Finding] = []
    for scope in all_scope_names:
        h_tbl = head_scopes.get(scope, {})
        b_tbl = base_scopes.get(scope, {})
        is_new_scope = scope not in base_scopes
        prefix = "" if scope == "root" else f"{scope}."

        handled_keys: set[str] = {"env"}

        # A. account_id must never be committed
        handled_keys.add("account_id")
        h_acct = h_tbl.get("account_id")
        b_acct = b_tbl.get("account_id")
        if h_acct is not None and h_acct != b_acct:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, "account_id"),
                    severity="block",
                    signal_id="wrangler_account_id_committed",
                    message=(
                        f"Wrangler config sets `{prefix}account_id`. Real Cloudflare "
                        "account IDs must never be committed to git."
                    ),
                    remediation=(
                        "Remove `account_id` from committed wrangler config and supply "
                        "CLOUDFLARE_ACCOUNT_ID via deployment environment."
                    ),
                )
            )

        # B. workers_dev and preview_urls: must be explicitly false on every
        # touched root config (new or existing), and never set to anything other
        # than false on env.<name> overrides
        for exp_key in ("workers_dev", "preview_urls"):
            handled_keys.add(exp_key)
            h_val = h_tbl.get(exp_key)
            b_val = b_tbl.get(exp_key)
            if scope == "root":
                if h_val is not False:
                    qualifier = "New" if is_new_scope else "Touched"
                    findings.append(
                        Finding(
                            path=change.path,
                            line=_find_line_in(change.head_content, exp_key) or 1,
                            severity="block",
                            signal_id="wrangler_unsafe_exposure",
                            message=(
                                f"{qualifier} Wrangler config omits or enables "
                                f"`{prefix}{exp_key}` (got {h_val!r}; must be explicitly `false`)."
                            ),
                            remediation=f"Set `{exp_key} = false` explicitly.",
                        )
                    )
            elif h_val is not None and h_val is not False:
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, exp_key) or 1,
                        severity="block",
                        signal_id="wrangler_unsafe_exposure",
                        message=(
                            f"Wrangler exposure setting `{prefix}{exp_key}` is set to "
                            f"{h_val!r} (must be `false`)."
                        ),
                        remediation=f"Set `{prefix}{exp_key} = false` or remove the unsafe override.",
                    )
                )

        # C. [build] command (executes on deployment machine)
        handled_keys.add("build")
        if h_tbl.get("build") != b_tbl.get("build") and h_tbl.get("build") is not None:
            findings.append(
                Finding(
                    path=change.path,
                    line=_find_line_in(change.head_content, "build"),
                    severity="block",
                    signal_id="wrangler_build_command",
                    message=(
                        f"Wrangler config adds or modifies `{prefix}build`, which "
                        "executes shell commands during deploy with deployment credentials."
                    ),
                    remediation="Remove `[build]` commands from committed Wrangler configs.",
                )
            )

        # D. [vars] -- hard-block security-critical vars; advise on others
        handled_keys.add("vars")
        h_vars = h_tbl.get("vars")
        b_vars = b_tbl.get("vars")
        if h_vars != b_vars:
            h_map = h_vars if isinstance(h_vars, dict) else {}
            b_map = b_vars if isinstance(b_vars, dict) else {}
            for var_key in sorted(set(h_map.keys()) | set(b_map.keys())):
                if h_map.get(var_key) == b_map.get(var_key):
                    continue
                if var_key in _WRANGLER_SECURITY_VARS:
                    findings.append(
                        Finding(
                            path=change.path,
                            line=_find_line_in(change.head_content, var_key),
                            severity="block",
                            signal_id="wrangler_security_var_change",
                            message=(
                                f"Security-critical Wrangler var `{prefix}vars.{var_key}` "
                                "was added, removed, or modified."
                            ),
                            remediation=(
                                "Do not alter trust-root, mailbox allowlist, or directory "
                                "URL vars without explicit out-of-band maintainer approval."
                            ),
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            path=change.path,
                            line=_find_line_in(change.head_content, var_key),
                            severity="advise",
                            signal_id="wrangler_config_change_requires_review",
                            message=(
                                f"Wrangler var `{prefix}vars.{var_key}` changed; requires "
                                "@ghstparticle/maintainers CODEOWNERS review."
                            ),
                            remediation="Confirm non-secret var change during maintainer review.",
                        )
                    )

        # E. High-risk settings in any config
        for hr_key in sorted(_WRANGLER_HIGH_RISK_KEYS):
            handled_keys.add(hr_key)
            if h_tbl.get(hr_key) != b_tbl.get(hr_key):
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, hr_key),
                        severity="block",
                        signal_id="wrangler_high_risk_setting",
                        message=(
                            f"High-risk Wrangler setting `{prefix}{hr_key}` was added, "
                            "removed, or modified."
                        ),
                        remediation=(
                            "Revert unintended changes to tail/logpush/unsafe/"
                            "compatibility_flags; intentional edits require explicit "
                            "@ghstparticle/maintainers review."
                        ),
                    )
                )

        # F. Remaining keys via allowlist: only _WRANGLER_BENIGN_ALLOWLIST passes silently
        remaining_keys = sorted((set(h_tbl.keys()) | set(b_tbl.keys())) - handled_keys)
        for key in remaining_keys:
            if h_tbl.get(key) == b_tbl.get(key):
                continue
            if key in _WRANGLER_BENIGN_ALLOWLIST:
                continue
            if is_ingress and key in _WRANGLER_INGRESS_BLOCK_KEYS:
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, key),
                        severity="block",
                        signal_id="wrangler_ingress_boundary_violation",
                        message=(
                            f"Ingress Worker Wrangler setting `{prefix}{key}` was added, "
                            "removed, or modified. mmv2-ingress must preserve its "
                            "zero-secrets, zero-send_email, zero-routes isolate boundary."
                        ),
                        remediation=(
                            "Revert changes to mmv2-ingress identity, routes, or bindings."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, key),
                        severity="advise",
                        signal_id="wrangler_config_change_requires_review",
                        message=(
                            f"Non-allowlisted Wrangler key `{prefix}{key}` was added, "
                            "removed, or modified; requires @ghstparticle/maintainers "
                            "CODEOWNERS review."
                        ),
                        remediation=(
                            "Have @ghstparticle/maintainers review this Wrangler config "
                            "diff (promoted to block under --strict)."
                        ),
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Signal dispatch
# ---------------------------------------------------------------------------


ALL_SIGNALS = (
    signal_workflow_yaml_valid,
    signal_scanner_gate_integrity,
    signal_unpinned_actions,
    signal_workflow_trust,
    signal_overly_broad_permissions,
    signal_remote_exec_or_obfuscated_shell,
    signal_package_json_supply_chain,
    signal_bunfig_supply_chain,
    signal_npmrc_supply_chain,
    signal_bun_lock_supply_chain,
    signal_foreign_lockfile,
    signal_wrangler_config,
)


def run_signals(change: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    for sig in ALL_SIGNALS:
        findings.extend(sig(change))
    return findings
