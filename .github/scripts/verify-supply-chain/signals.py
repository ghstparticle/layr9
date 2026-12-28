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
  6. package_json_and_bunfig           -- npm/bun lifecycle hooks, Bun
                                          trustedDependencies, unpinned git/url/
                                          git@/ssh:// /gist:/file: deps (including
                                          workspaces.catalog), and bunfig.toml
                                          preload or registry overrides.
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

_INTERPRETER = (
    r"(?:(?:/usr)?(?:/local)?/bin/)?"
    r"(?:sh|bash|zsh|dash|ksh|ash|python3?|perl|ruby|node|bun|eval)\b"
)

# Strictly linear-time privilege/wrapper prefix (no nested quantifiers and
# disjoint token classes: flags start with '-', env assignments contain '=',
# other non-interpreter args start with a non-dash char).
_NON_INTERPRETER_ARG = (
    r"(?!sh\b|bash\b|zsh\b|dash\b|ksh\b|ash\b|python3?\b|perl\b|ruby\b|node\b|bun\b|eval\b"
    r"|(?:/usr)?(?:/local)?/bin/)"
    r"[^-\s;|&'\"()]+"
)

_PRIV_PREFIX = (
    r"(?:(?:sudo|env|command)\s+"
    rf"(?:(?:--|-+[A-Za-z0-9-]+|{_NON_INTERPRETER_ARG})\s+)*)?"
)

_SHELL_EXEC = rf"{_PRIV_PREFIX}{_INTERPRETER}"

# Allow semicolons inside single-quoted or double-quoted URLs.
_CMD_ARGS = r"(?:[^\n;'\"|]|'[^'\n]*'|\"[^\"\n]*\")*"

_CURL_PIPE_PATTERNS = (
    # curl/wget ... | (or |&) [sudo -E] bash/sh/... (also handles intermediate pipes)
    re.compile(rf"\b(?:curl|wget)\b(?:{_CMD_ARGS}\|&?\s*)+{_SHELL_EXEC}"),
    # curl/wget ... | tee >(bash)
    re.compile(rf"\b(?:curl|wget)\b{_CMD_ARGS}\|&?\s*[^;\n]*>\(\s*{_SHELL_EXEC}"),
    # bash <(curl ...)
    re.compile(r"\b(?:sh|bash|zsh|dash|ksh|ash|source|\.)\s+<\(\s*(?:curl|wget)\b"),
    # eval "$(curl ...)" or sh -c "$(curl ...)"
    re.compile(
        r"\b(?:eval|(?:sh|bash|zsh|dash)\s+-[a-z]*c)\s+[\"']?\$\(\s*(?:curl|wget)\b"
    ),
)

_BASE64_EXEC_PATTERNS = (
    re.compile(
        rf"\b(?:base64|openssl\s+(?:enc\s+)?base64)\b[^|\n]*(?:-d|-D|--decode)\b"
        rf"(?:{_CMD_ARGS}\|&?\s*)+{_SHELL_EXEC}"
    ),
    re.compile(
        r"\b(?:eval|(?:sh|bash|zsh|dash)\s+-[a-z]*c)\s+[\"']?\$\("
        r"[^)\n]*\bbase64\b[^)\n]*(?:-d|-D|--decode)\b"
    ),
    re.compile(
        r"\b(?:sh|bash|zsh|dash|source|\.)\s+<\("
        r"[^)\n]*\bbase64\b[^)\n]*(?:-d|-D|--decode)\b"
    ),
    re.compile(r"\b(?:exec|eval)\s*\([^)\n]*\bb64decode\s*\("),
    re.compile(
        r"\b(?:eval|Function)\s*\([^)\n]*"
        r"(?:\batob\s*\(|Buffer\.from\s*\([^)]*['\"]base64['\"]\s*\))"
    ),
)

_URL_RE = re.compile(r"https?://[^\s;&|'\"<>]+", re.IGNORECASE)
_CURL_OUT_RE = re.compile(
    r"(?:(?:\s|^)(?:-[A-Za-z]*o|--output)(?:=|\s+)|>\s*)['\"]?([^\s;&|'\"<>]+)['\"]?"
)
_CURL_REMOTE_NAME_RE = re.compile(r"(?:\s|^)(?:-[A-Za-z]*O|--remote-name)\b")
_WGET_OUT_RE = re.compile(
    r"(?:(?:\s|^)(?:-[A-Za-z]*O|--output-document)(?:=|\s+)|>\s*)['\"]?([^\s;&|'\"<>]+)['\"]?"
)
_CMD_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;)\s*")


def _url_basename(segment: str) -> str | None:
    m = _URL_RE.search(segment)
    if not m:
        return None
    parsed_path = urlparse(m.group(0)).path
    name = PurePosixPath(parsed_path).name
    return name if name and name not in (".", "..", "/") else None


def _extract_download_target(segment: str) -> str | None:
    """Extract the local filename produced by a curl or wget command segment.

    Supports:
      - curl -o FILE, curl -so FILE, curl -fsSLo FILE, curl --output FILE, curl ... > FILE
      - curl -O URL, curl -fsSLO URL (URL basename)
      - wget -O FILE, wget -qO FILE, wget --output-document FILE, wget ... > FILE
      - bare wget URL (URL basename)
    """
    m_cmd = re.search(r"\b(curl|wget)\b", segment)
    if not m_cmd:
        return None
    tool = m_cmd.group(1)
    rest = segment[m_cmd.end() :]
    target: str | None = None
    if tool == "curl":
        m_out = _CURL_OUT_RE.search(rest)
        if m_out:
            target = m_out.group(1)
        elif _CURL_REMOTE_NAME_RE.search(rest):
            target = _url_basename(rest)
    else:
        m_out = _WGET_OUT_RE.search(rest)
        if m_out:
            target = m_out.group(1)
        else:
            target = _url_basename(rest)

    if not target or target in ("-", "/dev/null"):
        return None
    return target


def _scan_text_for_exec_patterns(
    text: str, *, is_js_like: bool = False
) -> list[tuple[str, int, str]]:
    """Return [(signal_id, line_no, snippet)] for every dangerous exec match."""
    hits: list[tuple[str, int, str]] = []
    logical_lines = _collapse_continuations(text, is_js_like=is_js_like)
    downloaded_targets: list[tuple[int, str]] = []

    for line_no, line in logical_lines:
        stripped = line.strip()
        if not stripped or _is_comment_line(stripped, is_js_like=is_js_like):
            continue
        matched_curl = False
        for pat in _CURL_PIPE_PATTERNS:
            m = pat.search(stripped)
            if m:
                hits.append(("remote_exec_pipe_to_shell", line_no, m.group(0)))
                matched_curl = True
                break

        # Track download-to-file targets and catch same-line or later-line execution
        if not matched_curl:
            for seg in _CMD_SPLIT_RE.split(stripped):
                target = _extract_download_target(seg)
                if target is not None:
                    downloaded_targets.append((line_no, target))
                else:
                    for _dl_line, prev_target in downloaded_targets:
                        if _executes_target(seg, prev_target):
                            hits.append(
                                (
                                    "remote_exec_pipe_to_shell",
                                    line_no,
                                    f"download-then-exec {prev_target}",
                                )
                            )
                            break

        for pat in _BASE64_EXEC_PATTERNS:
            m = pat.search(stripped)
            if m:
                hits.append(("base64_decoded_exec", line_no, m.group(0)))
                break
    return hits


def _executes_target(command_text: str, target: str) -> bool:
    escaped = re.escape(target)
    opt_dot_slash = "" if target.startswith(("./", "/")) else r"(?:\./)?"
    if re.search(
        rf"\b{_SHELL_EXEC}\s+[^\n;]*?['\"]?{opt_dot_slash}{escaped}['\"]?(?:\s|$|;|&|\|)",
        command_text,
    ):
        return True
    if re.search(
        rf"(?:^|[;&|]\s*)(?:source|\.)\s+['\"]?{opt_dot_slash}{escaped}['\"]?(?:\s|$|;|&|\|)",
        command_text,
    ):
        return True
    # Direct execution via ./target (or absolute /path/target) without requiring chmod on the same line
    if target.startswith(("./", "/")):
        if re.search(rf"(?:^|[;&|]\s*)['\"]?{escaped}['\"]?(?:\s|$|;|&|\|)", command_text):
            return True
    else:
        if re.search(rf"(?:^|[;&|]\s*)['\"]?\./{escaped}['\"]?(?:\s|$|;|&|\|)", command_text):
            return True
    return False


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

    is_js_like = PurePosixPath(change.path).suffix.lower() in _JS_EXTENSIONS

    if yaml_surface:
        head_hits: list[tuple[str, int | None, str]] = []
        for block in _extract_run_blocks(
            _parse_workflow(change.head_content), composite=composite
        ):
            for sig_id, _rel_line, snippet in _scan_text_for_exec_patterns(
                block, is_js_like=False
            ):
                head_hits.append(
                    (sig_id, _find_line_in(change.head_content, snippet.split()[0]), snippet)
                )
        base_counter: Counter[tuple[str, str]] = Counter()
        for block in _extract_run_blocks(
            _parse_workflow(change.base_content), composite=composite
        ):
            for sig_id, _rel_line, snippet in _scan_text_for_exec_patterns(
                block, is_js_like=False
            ):
                base_counter[(sig_id, snippet)] += 1
    else:
        head_hits = [
            (sig_id, line_no, snippet)
            for sig_id, line_no, snippet in _scan_text_for_exec_patterns(
                change.head_content, is_js_like=is_js_like
            )
        ]
        base_counter = Counter()
        if change.base_content is not None:
            for sig_id, _line_no, snippet in _scan_text_for_exec_patterns(
                change.base_content, is_js_like=is_js_like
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
            while i < n and raw[i] != "\n":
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

        # B. workers_dev and preview_urls: must be explicitly false on new root
        # configs, and never changed to anything other than false on existing configs
        for exp_key in ("workers_dev", "preview_urls"):
            handled_keys.add(exp_key)
            h_val = h_tbl.get(exp_key)
            b_val = b_tbl.get(exp_key)
            if is_new_scope and scope == "root":
                if h_val is not False:
                    findings.append(
                        Finding(
                            path=change.path,
                            line=_find_line_in(change.head_content, exp_key) or 1,
                            severity="block",
                            signal_id="wrangler_unsafe_exposure",
                            message=(
                                f"New Wrangler config omits or enables `{prefix}{exp_key}` "
                                f"(got {h_val!r}; must be explicitly `false`)."
                            ),
                            remediation=f"Set `{exp_key} = false` explicitly.",
                        )
                    )
            elif h_val != b_val and h_val is not False:
                findings.append(
                    Finding(
                        path=change.path,
                        line=_find_line_in(change.head_content, exp_key) or 1,
                        severity="block",
                        signal_id="wrangler_unsafe_exposure",
                        message=(
                            f"Wrangler exposure setting `{prefix}{exp_key}` was changed "
                            f"from {b_val!r} to {h_val!r} (must remain `false`)."
                        ),
                        remediation=f"Keep `{exp_key} = false`.",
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
    signal_wrangler_config,
)


def run_signals(change: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    for sig in ALL_SIGNALS:
        findings.extend(sig(change))
    return findings
