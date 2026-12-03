import json
import os
from typing import Dict, Any
from app.core.models import SecurityVulnerabilitySummary, CodeQualitySummary


class SecurityCollector:
    """
    Parses Trivy container vulnerability scan outputs and SonarQube quality report files.
    """

    def parse_trivy_json(self, trivy_file_path: str) -> SecurityVulnerabilitySummary:
        """
        Parses Trivy JSON output report.
        """
        summary = SecurityVulnerabilitySummary()

        if not os.path.exists(trivy_file_path):
            return summary

        try:
            with open(trivy_file_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            results = data.get("Results", [])
            for res in results:
                vulnerabilities = res.get("Vulnerabilities", [])
                for v in vulnerabilities:
                    severity = v.get("Severity", "").upper()
                    if severity == "CRITICAL":
                        summary.critical_cves += 1
                    elif severity == "HIGH":
                        summary.high_cves += 1
                    elif severity == "MEDIUM":
                        summary.medium_cves += 1
                    elif severity == "LOW":
                        summary.low_cves += 1

            summary.trivy_issues_count = (
                summary.critical_cves + summary.high_cves + summary.medium_cves + summary.low_cves
            )
            return summary
        except Exception:
            return summary

    def parse_sonarqube_json(self, sonarqube_file_path: str) -> CodeQualitySummary:
        """
        Parses SonarQube issues or component measures JSON export.
        """
        cq = CodeQualitySummary()

        if not os.path.exists(sonarqube_file_path):
            return cq

        try:
            with open(sonarqube_file_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            issues = data.get("issues", [])
            for issue in issues:
                type_ = issue.get("type", "").upper()
                if type_ == "BUG":
                    cq.sonarqube_bugs += 1
                elif type_ == "VULNERABILITY":
                    cq.sonarqube_vulnerabilities += 1
                elif type_ in ["CODE_SMELL", "SMELL"]:
                    cq.code_smells += 1

            metrics = data.get("metrics", {})
            cq.duplicated_lines_density = float(metrics.get("duplicated_lines_density", 0.0))

            return cq
        except Exception:
            return cq
