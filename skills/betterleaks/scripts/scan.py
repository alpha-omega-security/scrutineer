#!/usr/bin/env python3
"""Run Betterleaks against ./src and emit Scrutineer findings.

Betterleaks' raw JSON contains matched credentials and related context. This
adapter only reads fields needed to identify and locate a detection. It never
copies raw matches, secrets, capture groups, or repository metadata.
"""
import json
import os
import shutil
import subprocess


FIXTURE_DIRS = {"testdata", "fixtures", "__fixtures__", "examples", "example"}
RULE_FILES = {".betterleaks.toml", "betterleaks.toml", ".gitleaks.toml", "gitleaks.toml"}


def main():
    if not os.path.isdir("./src"):
        print(json.dumps({"findings": [], "error": "no ./src directory"}))
        return

    if shutil.which("betterleaks") is None:
        print(json.dumps({"findings": [], "error": "betterleaks not on PATH"}))
        return

    proc = subprocess.run(
        [
            "betterleaks",
            "git",
            ".",
            "--output",
            "-",
            "--redact=100",
            "--exit-code",
            "0",
            "--no-banner",
        ],
        cwd="./src",
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        error = proc.stderr.strip() or f"betterleaks exited {proc.returncode}"
        print(json.dumps({"findings": [], "error": error[:2000]}))
        return

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(json.dumps({"findings": [], "error": f"betterleaks json: {exc}"}))
        return

    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        print(json.dumps({"findings": [], "error": "betterleaks json: expected a findings list"}))
        return

    findings = []
    for i, result in enumerate(data["findings"], start=1):
        if not isinstance(result, dict):
            continue
        rule_id = str(result.get("rule_id") or "betterleaks finding")
        location = result_location(result)
        reason = downgrade_reason(result, rule_id)
        severity = "Low" if reason else "High"
        rating = f"{severity} from Betterleaks rule {rule_id}"
        if reason:
            rating += f"; downgraded because {reason}. Credential validity is unconfirmed."
        finding = {
            "id": f"F{i}",
            "title": rule_id,
            "severity": severity,
            "cwe": "",
            "location": location,
            "locations": [location],
            "trace": str(result.get("description") or "Secret detected by Betterleaks."),
            "rating": rating,
        }
        confidence = result_confidence(result)
        if confidence:
            finding["confidence"] = confidence
        findings.append(finding)

    print(json.dumps({"findings": findings}))


def downgrade_reason(result, rule_id):
    path = result_path(result).replace("\\", "/").lower()
    parts = path.split("/")
    name = parts[-1]
    if name.endswith("_test.go") or FIXTURE_DIRS.intersection(parts[:-1]):
        return "the detection is in a test, fixture or example path"
    if name in RULE_FILES:
        return "the detection is in a secret-scanner rule file"
    if name == "licenses.json" and rule_id == "generic-api-key":
        return "the generic key detection is in license data"
    return ""


def result_path(result):
    return str((result.get("location") or {}).get("path") or "")


def result_location(result):
    path = result_path(result).removeprefix("./")
    if not path:
        return "unknown"
    line = result["location"].get("start_line")
    return f"{path}:{line}" if isinstance(line, int) and line > 0 else path


def result_confidence(result):
    confidence = str(result.get("confidence") or "").lower()
    return confidence if confidence in {"low", "medium", "high"} else ""


if __name__ == "__main__":
    main()
