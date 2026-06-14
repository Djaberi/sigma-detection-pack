#!/usr/bin/env python3
"""
coverage_matrix.py

Scans all Sigma rules and prints a MITRE ATT&CK coverage summary as a Markdown
table: which tactics and techniques the pack currently detects, and how many
rules map to each. Useful for spotting gaps and for keeping the README honest.

Usage:
    python tests/coverage_matrix.py            # print to stdout
    python tests/coverage_matrix.py --write    # update COVERAGE.md
"""

import argparse
import glob
import sys

try:
    import yaml
except ImportError:
    print("PyYAML required: pip install pyyaml", file=sys.stderr)
    sys.exit(2)

# Friendly names for the tactic tags Sigma uses
TACTIC_NAMES = {
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def parse_tags(tags):
    tactics, techniques = set(), set()
    for t in tags:
        t = str(t)
        if not t.startswith("attack."):
            continue
        val = t.split("attack.", 1)[1]
        if val.startswith("t") and val[1:2].isdigit():
            techniques.add(val.upper())
        elif val in TACTIC_NAMES:
            tactics.add(val)
    return tactics, techniques


def build():
    rows = []
    tactic_counts = {}
    for path in sorted(glob.glob("rules/**/*.yml", recursive=True)):
        rule = yaml.safe_load(open(path))
        tactics, techniques = parse_tags(rule.get("tags", []))
        for ta in tactics:
            tactic_counts[ta] = tactic_counts.get(ta, 0) + 1
        rows.append((rule.get("title", "?"),
                     ", ".join(TACTIC_NAMES.get(t, t) for t in sorted(tactics)) or "-",
                     ", ".join(sorted(techniques)) or "-",
                     rule.get("level", "?")))
    return rows, tactic_counts


def render(rows, tactic_counts):
    out = ["# ATT&CK Coverage", ""]
    out.append(f"**{len(rows)} rules** across **{len(tactic_counts)} tactics**.")
    out.append("")
    out.append("## By tactic")
    out.append("")
    out.append("| Tactic | Rules |")
    out.append("|--------|-------|")
    for ta, c in sorted(tactic_counts.items(), key=lambda x: -x[1]):
        out.append(f"| {TACTIC_NAMES.get(ta, ta)} | {c} |")
    out.append("")
    out.append("## All rules")
    out.append("")
    out.append("| Rule | Tactic | Technique | Severity |")
    out.append("|------|--------|-----------|----------|")
    for title, tac, tech, lvl in rows:
        out.append(f"| {title} | {tac} | {tech} | {lvl} |")
    out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="write COVERAGE.md")
    args = ap.parse_args()
    rows, counts = build()
    md = render(rows, counts)
    if args.write:
        with open("COVERAGE.md", "w") as f:
            f.write(md + "\n")
        print("wrote COVERAGE.md")
    else:
        print(md)


if __name__ == "__main__":
    main()
