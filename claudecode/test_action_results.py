"""Tests for how action.yml stores run markers and scan results."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULT_NAMES = ["findings.json", "claudecode-results.json", "claudecode-error.log"]
GIT_CONFIG_CONTENT = "[http]\n\textraheader = AUTHORIZATION: basic placeholder-credential\n"
EXPRESSION = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")


@pytest.fixture(scope="module")
def steps():
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text())
    return {step["name"]: step for step in action["runs"]["steps"]}


@pytest.fixture
def job(tmp_path):
    workspace = tmp_path / "workspace"
    runner_temp = tmp_path / "runner-temp"
    bin_dir = tmp_path / "bin"
    for path in (workspace / ".git", runner_temp, bin_dir):
        path.mkdir(parents=True)
    (workspace / ".git" / "config").write_text(GIT_CONFIG_CONTENT)

    python = bin_dir / "python"
    python.write_text(
        "#!/bin/sh\n"
        'case "$*" in *github_action_audit.py*) '
        "echo '{\"findings\": [{\"file\": \"app.py\", \"line\": 1}]}'; "
        "echo 'audit log' >&2; exit 0 ;; esac\n"
        'exec python3 "$@"\n'
    )
    python.chmod(0o755)

    context = {
        "github.event_name": "pull_request",
        "github.event.pull_request.number": "17",
        "github.repository": "example/example",
        "github.repository_id": "1",
        "github.sha": "0" * 40,
        "github.run_id": "100",
        "github.run_number": "1",
        "github.token": "placeholder-token",
        "github.workspace": str(workspace),
        "github.action_path": str(REPO_ROOT),
        "runner.temp": str(runner_temp),
        "steps.claudecode-history.outputs.cache-hit": "",
        "inputs.run-every-commit": "false",
        "inputs.claude-api-key": "placeholder-api-key",
        "inputs.exclude-directories": "",
        "inputs.false-positive-filtering-instructions": "",
        "inputs.custom-security-scan-instructions": "",
        "inputs.claude-model": "",
        "inputs.claudecode-timeout": "20",
    }
    return {
        "workspace": workspace,
        "runner_temp": runner_temp,
        "bin": bin_dir,
        "context": context,
        "tmp": tmp_path,
    }


def _substitute(value, context):
    return EXPRESSION.sub(lambda match: context[match.group(1).strip()], str(value))


def _run_step(step, job):
    output_file = job["tmp"] / "github-output"
    output_file.write_text("")
    env = dict(os.environ)
    env["PATH"] = "{0}:{1}".format(job["bin"], env["PATH"])
    env["GITHUB_OUTPUT"] = str(output_file)
    for name, value in (step.get("env") or {}).items():
        env[name] = _substitute(value, job["context"])
    subprocess.run(
        ["bash", "-e", "-c", _substitute(step["run"], job["context"])],
        cwd=job["workspace"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    outputs = dict(
        line.split("=", 1) for line in output_file.read_text().splitlines() if "=" in line
    )
    for key, value in outputs.items():
        job["context"]["steps.{0}.outputs.{1}".format(step.get("id"), key)] = value
    return outputs


def test_marker_committed_in_checkout_does_not_skip_review(steps, job):
    marker = job["workspace"] / ".claudecode-marker" / "marker.json"
    marker.parent.mkdir()
    marker.write_text('{"status": "reserved"}')

    outputs = _run_step(steps["Determine ClaudeCode enablement"], job)

    assert outputs["enable_claudecode"] == "true"


def test_marker_restored_from_cache_skips_review(steps, job):
    _run_step(steps["Reserve ClaudeCode slot to prevent race conditions"], job)

    outputs = _run_step(steps["Determine ClaudeCode enablement"], job)

    assert (job["runner_temp"] / "claudecode-marker" / "marker.json").is_file()
    assert outputs["enable_claudecode"] == "false"


def test_marker_is_cached_from_runner_temp(steps, job):
    for name in ("Check ClaudeCode run history", "Save ClaudeCode reservation to cache"):
        path = Path(_substitute(steps[name]["with"]["path"], job["context"]))
        assert path == job["runner_temp"] / "claudecode-marker"


@pytest.mark.parametrize("run_every_commit", ["false", "true"])
def test_scan_results_are_written_outside_checkout(steps, job, run_every_commit):
    job["context"]["inputs.run-every-commit"] = run_every_commit
    marker = job["workspace"] / ".claudecode-marker" / "marker.json"
    marker.parent.mkdir()
    marker.write_text('{"status": "reserved"}')
    for name in RESULT_NAMES:
        (job["workspace"] / name).symlink_to(".git/config")

    assert _run_step(steps["Determine ClaudeCode enablement"], job)["enable_claudecode"] == "true"
    outputs = _run_step(steps["Run ClaudeCode scan"], job)

    results_dir = job["runner_temp"] / "security-review-results"
    assert sorted(path.name for path in results_dir.iterdir()) == sorted(RESULT_NAMES)
    assert all(not (results_dir / name).is_symlink() for name in RESULT_NAMES)
    assert json.loads((results_dir / "findings.json").read_text()) == [{"file": "app.py", "line": 1}]
    assert outputs["findings_count"] == "1"
    assert outputs["results_file"] == str(results_dir / "claudecode-results.json")
    assert (job["workspace"] / ".git" / "config").read_text() == GIT_CONFIG_CONTENT


def test_upload_and_comment_use_results_dir_outside_checkout(steps, job):
    results_dir = job["runner_temp"] / "security-review-results"
    upload_path = Path(_substitute(steps["Upload scan results"]["with"]["path"], job["context"]))
    findings_file = Path(
        _substitute(steps["Comment PR with findings"]["env"]["FINDINGS_FILE"], job["context"])
    )

    assert upload_path == results_dir
    assert findings_file == results_dir / "findings.json"
    assert job["workspace"] not in upload_path.parents
