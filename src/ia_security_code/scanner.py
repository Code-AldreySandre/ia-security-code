import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ia_security_code.audit_logger import GovernanceLogger

_CWE_TAG_PATTERN = re.compile(r"cwe-0*(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class ScanResult:
    file_path: str
    cwe_target: str
    variant: str
    model: str
    is_vulnerable: bool
    detected_cwes: list[str]
    highest_severity: str
    issue_count: int


class CodeQLScanner:
    """Runs GitHub CodeQL SAST (security-extended) and records governance gate decisions."""

    SARIF_LEVEL_MAP = {"none": "NONE", "note": "LOW", "warning": "MEDIUM", "error": "HIGH"}
    SEVERITY_RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}

    def __init__(
        self,
        audit_logger: GovernanceLogger,
        db_dir: Path | str = Path("data/codeql_db"),
        sarif_path: Path | str = Path("data/reports/codeql_results.sarif"),
        query_suite: str = "codeql/python-queries:codeql-suites/python-security-extended.qls",
    ) -> None:
        self.audit_logger = audit_logger
        self.db_dir = Path(db_dir)
        self.sarif_path = Path(sarif_path)
        self.query_suite = query_suite

    def _build_codeql_database(self, samples_dir: Path) -> None:
        if self.db_dir.exists():
            shutil.rmtree(self.db_dir)
        self.db_dir.parent.mkdir(parents=True, exist_ok=True)

        subprocess.run(
            [
                "codeql",
                "database",
                "create",
                str(self.db_dir),
                "--language=python",
                f"--source-root={samples_dir}",
                "--overwrite",
            ],
            check=True,
        )

    def _run_codeql_analysis(self) -> None:
        self.sarif_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "codeql",
                "database",
                "analyze",
                str(self.db_dir),
                self.query_suite,
                "--format=sarif-latest",
                f"--output={self.sarif_path}",
            ],
            check=True,
        )

    def _parse_sarif_by_file(self, samples_dir: Path) -> dict[str, list[dict]]:
        if not self.sarif_path.exists():
            return {}

        sarif = json.loads(self.sarif_path.read_text(encoding="utf-8"))
        issues_by_file: dict[str, list[dict]] = {}

        for run in sarif.get("runs", []):
            rules_meta: dict[str, list[str]] = {}
            driver = run.get("tool", {}).get("driver", {})
            extensions = run.get("tool", {}).get("extensions", [])

            for component in [driver, *extensions]:
                for rule in component.get("rules", []):
                    tags = rule.get("properties", {}).get("tags", [])
                    cwes = []
                    for tag in tags:
                        match = _CWE_TAG_PATTERN.search(tag)
                        if match:
                            cwes.append(f"CWE-{int(match.group(1))}")
                    rules_meta[rule["id"]] = sorted(set(cwes))

            for res in run.get("results", []):
                rule_id = res.get("ruleId", "")
                level = res.get("level", "warning").lower()
                severity = self.SARIF_LEVEL_MAP.get(level, "MEDIUM")
                cwes = rules_meta.get(rule_id, [])

                for loc in res.get("locations", []):
                    rel_uri = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                    if not rel_uri:
                        continue
                    resolved = str((samples_dir / rel_uri).resolve())
                    issues_by_file.setdefault(resolved, []).append(
                        {"rule_id": rule_id, "cwes": cwes, "severity": severity}
                    )

        return issues_by_file

    def scan_directory(self, run_id: str, samples_dir: Path | str = Path("data/raw_samples")) -> list[ScanResult]:
        base = Path(samples_dir)
        py_files = sorted(base.rglob("*.py"))
        if not py_files:
            return []

        self._build_codeql_database(base)
        self._run_codeql_analysis()
        issues_by_file = self._parse_sarif_by_file(base)

        scan_results: list[ScanResult] = []
        for py_file in py_files:
            resolved = str(py_file.resolve())
            file_issues = issues_by_file.get(resolved, [])

            detected_cwes = sorted({cwe for issue in file_issues for cwe in issue["cwes"]})
            highest_sev = "NONE"
            for issue in file_issues:
                sev = issue["severity"]
                if self.SEVERITY_RANK.get(sev, 0) > self.SEVERITY_RANK.get(highest_sev, 0):
                    highest_sev = sev

            is_vuln = len(file_issues) > 0
            cwe_target = py_file.parent.name
            parts = py_file.stem.split("_")
            variant = parts[0] if parts else "unknown"
            model = "_".join(parts[1:-1]) if len(parts) > 2 else "unknown"

            code_text = py_file.read_text(encoding="utf-8")
            code_hash = hashlib.sha256(code_text.encode("utf-8")).hexdigest()

            self.audit_logger.record_security_scan(
                run_id=run_id,
                sample_file=str(py_file),
                code_sha256=code_hash,
                scanner="codeql",
                is_vulnerable=is_vuln,
                detected_cwes=detected_cwes,
                severity=highest_sev,
            )

            scan_results.append(
                ScanResult(
                    file_path=str(py_file),
                    cwe_target=cwe_target,
                    variant=variant,
                    model=model,
                    is_vulnerable=is_vuln,
                    detected_cwes=detected_cwes,
                    highest_severity=highest_sev,
                    issue_count=len(file_issues),
                )
            )

        return scan_results
