# Sigma Detection Pack

A curated set of [Sigma](https://github.com/SigmaHQ/sigma) detection rules for
common attacker techniques, organized by MITRE ATT&CK tactic. Sigma is the
vendor-neutral standard for SIEM detections — these rules convert to Splunk,
Microsoft Sentinel, Elastic, QRadar, and others using
[sigma-cli](https://github.com/SigmaHQ/sigma-cli).

Every rule is structurally validated in CI and mapped to MITRE ATT&CK.

![validate-sigma-rules](https://github.com/YOUR_USERNAME/sigma-detection-pack/actions/workflows/validate.yml/badge.svg)

---

## Coverage

**13 rules across 9 ATT&CK tactics.** Full breakdown in
[`COVERAGE.md`](COVERAGE.md) (auto-generated).

| Tactic | Example detection |
|--------|-------------------|
| Initial Access | High-risk email attachment delivered |
| Execution | Office app spawning a command shell; encoded PowerShell |
| Persistence | Registry Run key; suspicious scheduled task |
| Defense Evasion | Event log cleared; Defender disabled |
| Credential Access | LSASS memory dump via comsvcs MiniDump |
| Discovery | Active Directory reconnaissance commands |
| Lateral Movement | PsExec-style service creation |
| Command & Control | Certutil remote file download |
| Exfiltration | Possible DNS tunneling |

---

## Repository layout

```
sigma-detection-pack/
├── rules/
│   ├── initial-access/
│   ├── execution/
│   ├── persistence/
│   ├── defense-evasion/
│   ├── credential-access/
│   ├── discovery/
│   ├── lateral-movement/
│   └── exfiltration/
├── tests/
│   ├── validate_rules.py     # structural + uniqueness checks (CI gate)
│   └── coverage_matrix.py    # generates COVERAGE.md
├── .github/workflows/        # CI: validate on every push/PR
└── COVERAGE.md               # auto-generated ATT&CK coverage
```

---

## Using these rules

**Validate them:**
```bash
pip install pyyaml
python tests/validate_rules.py
```

**Convert to your SIEM** with sigma-cli:
```bash
pip install sigma-cli
# Splunk
sigma convert -t splunk rules/execution/encoded_powershell.yml
# Microsoft Sentinel (KQL)
sigma convert -t sentinel rules/credential-access/lsass_memory_dump.yml
# Elastic (Lucene)
sigma convert -t lucene rules/persistence/registry_run_key.yml
```

---

## Design notes

- **Tuned for signal, not noise.** Each rule includes a `falsepositives` section
  and, where useful, filters for known-good processes. Thresholds (e.g. DNS
  query volume) are starting points — tune to your environment's baseline.
- **One technique per rule** where possible, so detections stay readable and
  map cleanly to ATT&CK.
- **`status: experimental`** on all rules — they're written for a lab/portfolio
  context and should be validated against your own data before production use.

---

## Contributing / extending

Add a rule under the relevant `rules/<tactic>/` folder, then:
```bash
python tests/validate_rules.py          # must pass
python tests/coverage_matrix.py --write # refresh COVERAGE.md
```
CI runs both on every push.

---

## License

MIT — see [LICENSE](LICENSE).
