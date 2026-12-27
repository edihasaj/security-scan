"""Scan one repository for known-vulnerable packages and committed secrets.

Clones the repository, never runs its code, and deletes the clone afterwards.
Both tools get our configuration, so a scanned repository's own settings do not count.
Reports hold no secret values: gitleaks redacts them, and its raw output is deleted after parsing.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

INSTALLED = Path(__file__).resolve().parent
LEVELS = ("critical", "high", "medium", "low", "unknown")
OSV_NO_PACKAGES = 128
MAVEN = "https://maven-central.storage-download.googleapis.com/maven2"  # Maven Central itself refuses requests from Cloudflare


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def run(step: str, command: list[str], ok: tuple[int, ...] = (0,), timeout: int = 1200) -> tuple[int, str]:
    environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_NOSYSTEM": "1"}
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=environment, check=False)
    if result.returncode not in ok:
        # Tool output can quote repository content, so only the clone, which has read none yet, explains itself.
        reason = f": {' '.join(result.stderr.split())[-160:]}" if step == "git clone" and result.stderr else ""
        raise RuntimeError(f"{step} exited {result.returncode}{reason}")
    return result.returncode, result.stdout + result.stderr


def git(*arguments: str) -> list[str]:
    return ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", *arguments]


def level(score: str, identifiers: list[str]) -> str:
    if any(name.startswith("MAL-") for name in identifiers):  # a known-malicious package, usually published without a score
        return "critical"
    try:
        value = float(score)
    except ValueError:
        return "unknown"
    if value >= 9:
        return "critical"
    if value >= 7:
        return "high"
    return "medium" if value >= 4 else "low"


def parse_osv(report: dict[str, Any] | None, root: Path) -> list[dict[str, Any]]:
    found = []
    for result in (report or {}).get("results") or []:
        source = result["source"]["path"].removeprefix(f"{root}/")
        for entry in result.get("packages") or []:
            package = entry["package"]
            for group in entry.get("groups") or []:
                found.append({
                    "level": level(group.get("max_severity") or "", group["ids"]),
                    "score": group.get("max_severity") or "",
                    "package": package["name"],
                    "version": package.get("version", ""),
                    "id": group["ids"][0],
                    "file": source,
                })
    return sorted(found, key=lambda item: (LEVELS.index(item["level"]), item["package"], item["file"]))


def unresolved_files(output: str, root: Path) -> list[str]:
    """Manifests whose indirect packages osv-scanner could not look up. It only logs this and still exits normally."""
    found = re.findall(r"failed resolution for (.+?): ", output)
    return sorted({name.removeprefix(str(root).lstrip("/") + "/") for name in found})


def parse_gitleaks(history: list[dict[str, Any]] | None, current: list[dict[str, Any]] | None,
                   root: Path) -> list[dict[str, Any]]:
    def shape(item: dict[str, Any], is_current: bool) -> dict[str, Any]:
        return {"rule": item["RuleID"], "file": item["File"].removeprefix(f"{root}/"), "line": item["StartLine"],
                "commit": (item.get("Commit") or "")[:10], "date": (item.get("Date") or "")[:10], "current": is_current}

    present = [shape(item, True) for item in current or []]
    where = {(item["rule"], item["file"]) for item in present}
    past = [shape(item, False) for item in history or []]
    return present + [item for item in past if (item["rule"], item["file"]) not in where]


def scan_clone(repo: str, clone: Path, work: Path) -> dict[str, Any]:
    (clone / ".gitleaksignore").unlink(missing_ok=True)  # gitleaks always reads this one from the target
    commit = subprocess.check_output(git("-C", str(clone), "rev-parse", "--short", "HEAD"), text=True).strip()
    osv, past, present = work / "osv.json", work / "history.json", work / "current.json"
    # The default lookup service speaks gRPC, which cannot pass through the Worker. "native" asks a Maven registry and PyPI over HTTPS.
    code, output = run("osv-scanner", ["osv-scanner", "scan", "source", "--recursive", "--no-ignore", "--no-call-analysis=all", "--data-source", "native", "--maven-registry", MAVEN,
                               "--config", str(INSTALLED / "osv-scanner.toml"), "--format", "json", "--output-file", str(osv),
                               str(clone)], ok=(0, 1, OSV_NO_PACKAGES))
    leaks = ["--config", str(INSTALLED / "gitleaks.toml"), "--redact=100", "--no-banner", "--report-format", "json", "--exit-code", "0"]
    run("gitleaks history", ["gitleaks", "git", *leaks, "--report-path", str(past), str(clone)])
    run("gitleaks files", ["gitleaks", "dir", *leaks, "--report-path", str(present), str(clone)])
    if code != OSV_NO_PACKAGES and read_json(osv) is None:
        raise RuntimeError("osv-scanner wrote no report")
    if read_json(past) is None or read_json(present) is None:
        raise RuntimeError("gitleaks wrote no report")
    return {"repo": repo, "commit": commit, "finished": now(), "scanned_packages": code != OSV_NO_PACKAGES,
            "unresolved": unresolved_files(output, clone),
            "packages": parse_osv(read_json(osv), clone),
            "secrets": parse_gitleaks(read_json(past), read_json(present), clone)}


def scan_repo(repo: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="scan-", ignore_cleanup_errors=True) as folder:
        work = Path(folder)
        clone = work / "clone"
        run("git clone", git("clone", "--quiet", f"https://github.com/{repo}.git", str(clone)))
        return scan_clone(repo, clone, work)
