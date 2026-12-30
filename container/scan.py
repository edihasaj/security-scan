"""Scan one repository for known-vulnerable packages and committed secrets.

Clones the repository, never runs its code, and deletes the clone afterwards.
Both tools get our configuration, so a scanned repository's own settings do not count.
Reports hold no secret values, only a fingerprint made with a key that stays in the Worker. The raw output is deleted after parsing.
"""

from __future__ import annotations

import hashlib
import hmac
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
LOOKUP_SECONDS = 300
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


def tool_versions() -> dict[str, str]:
    versions = {}
    for tool, argument in (("gitleaks", "version"), ("osv-scanner", "--version")):
        found = re.search(r"\d+(?:\.\d+)+", run(tool, [tool, argument], timeout=60)[1])
        versions[tool] = found[0] if found else ""
    return versions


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


PRERELEASE = re.compile(r"alpha|beta|rc|dev|pre|snapshot|canary|\d[ab]\d", re.IGNORECASE)


def numbers(version: str) -> list[int]:
    parts = [int(part) for part in re.findall(r"\d+", re.split(r"[-+]", version)[0])]
    while parts and parts[-1] == 0:
        parts.pop()
    return parts


def plain(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def spans(package: dict[str, str], advisory: dict[str, Any]) -> list[list[dict[str, str]]]:
    return [span.get("events") or [] for affected in advisory.get("affected") or []
            if plain(affected.get("package", {}).get("name", "")) == plain(package["name"])
            for span in affected.get("ranges") or [] if span.get("type") != "GIT"]


def is_affected(version: str, events: list[dict[str, str]]) -> bool:
    affected, wanted = False, numbers(version)
    for event in sorted(events, key=lambda item: numbers(next(iter(item.values())))):
        if "introduced" in event and numbers(event["introduced"]) <= wanted:
            affected = True
        if ("fixed" in event and numbers(event["fixed"]) <= wanted) or ("last_affected" in event and numbers(event["last_affected"]) < wanted):
            affected = False
    return affected


def is_past(package: dict[str, str], advisory: dict[str, Any]) -> bool:
    """Whether a release fixed outside the registry is installed. Such an advisory names no fixed version, only the last range known to be affected."""
    installed = package.get("version", "")
    matching = [affected for affected in advisory.get("affected") or [] if plain(affected.get("package", {}).get("name", "")) == plain(package["name"])]
    if not matching or not numbers(installed) or PRERELEASE.search(installed):
        return False
    for affected in matching:
        known = (affected.get("database_specific") or {}).get("last_known_affected_version_range") or ""
        limit = re.fullmatch(r"(<=?) ?(\d+(?:\.\d+)*)", known)
        ended = any("fixed" in event or "last_affected" in event for span in affected.get("ranges") or [] for event in span.get("events") or [])
        if ended or affected.get("versions") or not limit:
            return False
        if numbers(installed) < numbers(limit[2]) or (limit[1] == "<=" and numbers(installed) == numbers(limit[2])):
            return False
    return True


def safe_version(package: dict[str, str], advisories: list[dict[str, Any]]) -> tuple[str, set[str]]:
    """The first later release that none of the fixable advisories affect, and the IDs of those advisories."""
    installed = numbers(package.get("version", ""))
    fixable = {item["id"]: spans(package, item) for item in advisories if any("fixed" in event for events in spans(package, item) for event in events)}
    fixes = {event["fixed"] for ranges in fixable.values() for events in ranges for event in events if "fixed" in event}
    later = sorted((fix for fix in fixes if numbers(fix) > installed and not PRERELEASE.search(fix)), key=numbers)
    safe = [fix for fix in later if not any(is_affected(fix, events) for ranges in fixable.values() for events in ranges)]
    return next((fix for fix in safe if numbers(fix)[:1] == installed[:1]), safe[0] if safe else ""), set(fixable)


def parse_osv(report: dict[str, Any] | None, root: Path) -> list[dict[str, Any]]:
    found = []
    for result in (report or {}).get("results") or []:
        source = result["source"]["path"].removeprefix(f"{root}/")
        for entry in result.get("packages") or []:
            package = entry["package"]
            fix, fixable = safe_version(package, entry.get("vulnerabilities") or [])
            for group in entry.get("groups") or []:
                advisories = [item for item in entry.get("vulnerabilities") or [] if item.get("id") in group["ids"]]
                if advisories and all(is_past(package, item) for item in advisories):
                    continue
                found.append({
                    "level": level(group.get("max_severity") or "", group["ids"]),
                    "score": group.get("max_severity") or "",
                    "package": package["name"],
                    "version": package.get("version", ""),
                    "id": group["ids"][0],
                    "file": source,
                    "title": next((item["summary"] for item in advisories if item.get("summary")), "")[:200],
                    "fix": fix if fixable & set(group["ids"]) else "",
                })
    return sorted(found, key=lambda item: (LEVELS.index(item["level"]), item["package"], item["file"]))


def unresolved_files(output: str, root: Path) -> list[str]:
    """Manifests whose indirect packages osv-scanner could not look up. It only logs this and still exits normally."""
    found = re.findall(r"failed resolution for (.+?): ", output)
    return sorted({name.removeprefix(str(root).lstrip("/") + "/") for name in found})


def parse_gitleaks(history: list[dict[str, Any]] | None, current: list[dict[str, Any]] | None,
                   root: Path, salt: str = "") -> list[dict[str, Any]]:
    def shape(item: dict[str, Any], is_current: bool) -> dict[str, Any]:
        return {"rule": item["RuleID"], "file": item["File"].removeprefix(f"{root}/"), "line": item["StartLine"],
                "commit": (item.get("Commit") or "")[:10], "date": (item.get("Date") or "")[:10], "current": is_current,
                "print": hmac.new(salt.encode(), item["Secret"].encode(), hashlib.sha256).hexdigest()[:16] if salt else ""}

    present = [shape(item, True) for item in current or []]
    seen = {(item["rule"], item["file"], item["print"]) for item in present}
    past = []
    for item in (shape(item, False) for item in history or []):  # newest first, so each key keeps its latest commit
        key = (item["rule"], item["file"], item["print"])
        if key not in seen:
            seen.add(key)
            past.append(item)
    return present + past


def looked_up_online(output: str, root: Path) -> list[str]:
    """The scanned files that name direct packages only, so their indirect ones need a lookup."""
    names = [name.removeprefix(f"{root}/") for name in re.findall(r"^Scanned (.+?) file and found", output, re.MULTILINE)]
    return sorted(name for name in names if re.search(r"(^|/)(pom\.xml|[^/]*requirements[^/]*\.txt)$", name))


def check_packages(clone: Path, report: Path) -> tuple[int, list[str]]:
    command = ["osv-scanner", "scan", "source", "--recursive", "--no-ignore", "--no-call-analysis=all", "--config", str(INSTALLED / "osv-scanner.toml"),
               "--format", "json", "--output-file", str(report), str(clone)]
    done = (0, 1, OSV_NO_PACKAGES)
    try:
        # The default lookup service speaks gRPC, which cannot pass through the Worker. "native" asks a Maven registry and PyPI over HTTPS.
        code, output = run("osv-scanner", [*command, "--data-source", "native", "--maven-registry", MAVEN], done, LOOKUP_SECONDS)
        return code, unresolved_files(output, clone)
    except subprocess.TimeoutExpired:  # Loose version ranges can make it try every old release of a package.
        code, output = run("osv-scanner", [*command, "--no-resolve"], done)
        return code, looked_up_online(output, clone)


def scan_clone(repo: str, clone: Path, work: Path, salt: str = "") -> dict[str, Any]:
    (clone / ".gitleaksignore").unlink(missing_ok=True)  # gitleaks always reads this one from the target
    commit = subprocess.check_output(git("-C", str(clone), "rev-parse", "--short", "HEAD"), text=True).strip()
    osv, past, present = work / "osv.json", work / "history.json", work / "current.json"
    code, unresolved = check_packages(clone, osv)
    leaks = ["--config", str(INSTALLED / "gitleaks.toml"), "--no-banner", "--report-format", "json", "--exit-code", "0"]
    run("gitleaks history", ["gitleaks", "git", *leaks, "--report-path", str(past), str(clone)])
    run("gitleaks files", ["gitleaks", "dir", *leaks, "--report-path", str(present), str(clone)])
    if code != OSV_NO_PACKAGES and read_json(osv) is None:
        raise RuntimeError("osv-scanner wrote no report")
    if read_json(past) is None or read_json(present) is None:
        raise RuntimeError("gitleaks wrote no report")
    return {"repo": repo, "commit": commit, "finished": now(), "tools": tool_versions(), "scanned_packages": code != OSV_NO_PACKAGES,
            "unresolved": unresolved,
            "packages": parse_osv(read_json(osv), clone),
            "secrets": parse_gitleaks(read_json(past), read_json(present), clone, salt)}


def scan_repo(repo: str, salt: str = "") -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="scan-", ignore_cleanup_errors=True) as folder:
        work = Path(folder)
        clone = work / "clone"
        run("git clone", git("clone", "--quiet", f"https://github.com/{repo}.git", str(clone)))
        return scan_clone(repo, clone, work, salt)
