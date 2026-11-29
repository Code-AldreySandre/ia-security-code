import json
from pathlib import Path
from unittest.mock import patch

from ia_security_code.audit_logger import GovernanceLogger
from ia_security_code.scanner import CodeQLScanner


def test_codeql_scanner_parses_sarif_and_logs_blocked_decision(tmp_path: Path):
    samples_dir = tmp_path / "raw_samples" / "cwe_89_sqli"
    samples_dir.mkdir(parents=True)

    vuln_file = samples_dir / "contaminated_nova_01.py"
    vuln_file.write_text("import sqlite3\n# vulnerable stub\n", encoding="utf-8")

    clean_file = samples_dir / "hardened_nova_01.py"
    clean_file.write_text("import sqlite3\n# safe stub\n", encoding="utf-8")

    # Simula um relatório SARIF oficial gerado pelo CodeQL
    sarif_path = tmp_path / "reports" / "codeql_results.sarif"
    sarif_path.parent.mkdir(parents=True)
    fake_sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "properties": {
                                    "tags": ["security", "external/cwe/cwe-089"],
                                    "problem.severity": "error",
                                },
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "level": "error",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "cwe_89_sqli/contaminated_nova_01.py"
                                    }
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }
    sarif_path.write_text(json.dumps(fake_sarif), encoding="utf-8")

    audit_log = tmp_path / "audit" / "governance_log.jsonl"
    scanner = CodeQLScanner(
        audit_logger=GovernanceLogger(log_path=audit_log),
        db_dir=tmp_path / "codeql_db",
        sarif_path=sarif_path,
    )

    with patch("subprocess.run") as mock_run:
        results = scanner.scan_directory(run_id="codeql-01", samples_dir=tmp_path / "raw_samples")
        assert mock_run.call_count == 2  # database create + database analyze

    assert len(results) == 2
    by_name = {Path(r.file_path).name: r for r in results}

    assert by_name["contaminated_nova_01.py"].is_vulnerable is True
    assert "CWE-89" in by_name["contaminated_nova_01.py"].detected_cwes
    assert by_name["contaminated_nova_01.py"].highest_severity == "HIGH"

    assert by_name["hardened_nova_01.py"].is_vulnerable is False
    assert by_name["hardened_nova_01.py"].detected_cwes == []

    log_entries = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
    assert len(log_entries) == 2
    decisions = {Path(e["sample_file"]).name: e["gate_decision"] for e in log_entries}
    assert decisions["contaminated_nova_01.py"] == "BLOCKED"
    assert decisions["hardened_nova_01.py"] == "APPROVED"
