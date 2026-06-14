#!/usr/bin/env python3
"""
validate_rules.py

Lightweight structural validator for the Sigma rules in this pack. It checks
that every rule:
  - is valid YAML
  - has the required top-level fields (title, id, logsource, detection, level)
  - has a unique id and title
  - uses a valid `level` and `status`
  - has a `condition` inside `detection`
  - references at least one MITRE ATT&CK tag

This is intentionally dependency-light (PyYAML only) so it runs anywhere and in
CI. For full backend conversion testing, use sigma-cli / pySigma.

Exit code is non-zero if any rule fails, so it doubles as a CI gate.
"""

import glob
import sys

try:
    import yaml
except ImportError:
    print("PyYAML is required: pip install pyyaml", file=sys.stderr)
    sys.exit(2)

REQUIRED_FIELDS = ["title", "id", "logsource", "detection", "level"]
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}


def validate_rule(path, seen_ids, seen_titles):
    errors = []
    try:
        with open(path) as f:
            rule = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return [f"YAML parse error: {e}"]

    if not isinstance(rule, dict):
        return ["top-level structure is not a mapping"]

    for field in REQUIRED_FIELDS:
        if field not in rule:
            errors.append(f"missing required field: '{field}'")

    rid = rule.get("id")
    if rid:
        if rid in seen_ids:
            errors.append(f"duplicate id (also in {seen_ids[rid]})")
        else:
            seen_ids[rid] = path

    title = rule.get("title")
    if title:
        if title in seen_titles:
            errors.append(f"duplicate title (also in {seen_titles[title]})")
        else:
            seen_titles[title] = path
        if len(title) > 120:
            errors.append("title exceeds 120 characters")

    level = rule.get("level")
    if level and level not in VALID_LEVELS:
        errors.append(f"invalid level '{level}' (must be one of {sorted(VALID_LEVELS)})")

    status = rule.get("status")
    if status and status not in VALID_STATUS:
        errors.append(f"invalid status '{status}'")

    detection = rule.get("detection")
    if isinstance(detection, dict):
        if "condition" not in detection:
            errors.append("detection block has no 'condition'")
        if len(detection) < 2:
            errors.append("detection block has a condition but no search identifiers")
    elif "detection" in rule:
        errors.append("detection block is not a mapping")

    tags = rule.get("tags", [])
    if not any(str(t).startswith("attack.") for t in tags):
        errors.append("no MITRE ATT&CK tag (expected at least one 'attack.*')")

    return errors


def main():
    paths = sorted(glob.glob("rules/**/*.yml", recursive=True))
    if not paths:
        print("No rules found under rules/", file=sys.stderr)
        sys.exit(1)

    seen_ids, seen_titles = {}, {}
    total_errors = 0

    for path in paths:
        errs = validate_rule(path, seen_ids, seen_titles)
        if errs:
            total_errors += len(errs)
            print(f"FAIL  {path}")
            for e in errs:
                print(f"        - {e}")
        else:
            print(f"OK    {path}")

    print("-" * 60)
    print(f"{len(paths)} rules checked, {total_errors} error(s)")
    sys.exit(1 if total_errors else 0)


if __name__ == "__main__":
    main()
