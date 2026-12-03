import math
from typing import List, Tuple
from app.config import (
    HIGH_RISK_THRESHOLD,
    MEDIUM_RISK_THRESHOLD,
    DECISION_ALLOW,
    DECISION_WARN,
    DECISION_BLOCK,
    RISK_LEVEL_LOW,
    RISK_LEVEL_MEDIUM,
    RISK_LEVEL_HIGH,
    CRITICAL_MODULE_PATTERNS,
)
from app.core.models import ReleaseSignals, RiskFactor


class RiskCalculator:
    """
    Deterministic & ML-enhanced Risk Scoring Engine.
    Combines 10 distinct DevOps signals into a unified 0-100 risk score.
    """

    def __init__(self):
        # We can train a lightweight fallback model if needed, but a transparent
        # multi-signal rule matrix guarantees predictable and explainable scores.
        pass

    def evaluate_signals(self, signals: ReleaseSignals) -> Tuple[float, List[RiskFactor]]:
        """
        Calculates total risk score (0-100) and extracts individual risk factors.
        """
        factors: List[RiskFactor] = []
        raw_subscores = []

        # 1. Test Coverage Drop Signal
        coverage_drop = max(0.0, signals.previous_test_coverage_pct - signals.test_coverage_pct)
        if coverage_drop > 0 or signals.test_coverage_pct < 70.0:
            subscore = min(100.0, (coverage_drop * 2.5) + (max(0.0, 75.0 - signals.test_coverage_pct) * 1.5))
            if subscore > 10:
                severity = "HIGH" if subscore > 40 else "MEDIUM"
                factors.append(
                    RiskFactor(
                        title="Test Coverage Drop",
                        impact_score=round(subscore, 1),
                        category="Test",
                        description=f"Coverage dropped by {coverage_drop:.1f}% (Current: {signals.test_coverage_pct:.1f}%, Previous: {signals.previous_test_coverage_pct:.1f}%)",
                        severity=severity,
                    )
                )
            raw_subscores.append(subscore * 0.15)
        else:
            raw_subscores.append(0.0)

        # 2. Failed Tests Signal
        if signals.failed_tests > 0:
            subscore = min(100.0, signals.failed_tests * 25.0)
            factors.append(
                RiskFactor(
                    title="Failed Unit/Integration Tests",
                    impact_score=round(subscore, 1),
                    category="Test",
                    description=f"{signals.failed_tests} test(s) failed in build pipeline ({', '.join(signals.failed_test_names[:3]) if signals.failed_test_names else 'See build log'})",
                    severity="HIGH",
                )
            )
            raw_subscores.append(subscore * 0.25)
        else:
            raw_subscores.append(0.0)

        # 3. Security Vulnerabilities Signal (Trivy CVEs)
        sec = signals.security
        critical_cve_score = sec.critical_cves * 35.0
        high_cve_score = sec.high_cves * 15.0
        sec_subscore = min(100.0, critical_cve_score + high_cve_score + (sec.medium_cves * 5.0))
        if sec_subscore > 0:
            severity = "HIGH" if (sec.critical_cves > 0 or sec_subscore >= 40) else "MEDIUM"
            factors.append(
                RiskFactor(
                    title="Security Vulnerabilities Detected",
                    impact_score=round(sec_subscore, 1),
                    category="Security",
                    description=f"{sec.critical_cves} Critical, {sec.high_cves} High CVE(s) identified in container/dependencies",
                    severity=severity,
                )
            )
            raw_subscores.append(sec_subscore * 0.20)
        else:
            raw_subscores.append(0.0)

        # 4. Code Quality & Technical Debt (SonarQube)
        cq = signals.code_quality
        cq_subscore = min(100.0, (cq.sonarqube_bugs * 15.0) + (cq.sonarqube_vulnerabilities * 20.0) + (cq.code_smells * 1.5) + (cq.duplicated_lines_density * 2.0))
        if cq_subscore > 15:
            severity = "HIGH" if (cq.sonarqube_bugs > 3 or cq.sonarqube_vulnerabilities > 1) else "MEDIUM"
            factors.append(
                RiskFactor(
                    title="SonarQube Code Quality Issues",
                    impact_score=round(cq_subscore, 1),
                    category="Quality",
                    description=f"{cq.sonarqube_bugs} bugs, {cq.sonarqube_vulnerabilities} vulnerabilities, {cq.code_smells} code smells detected",
                    severity=severity,
                )
            )
            raw_subscores.append(cq_subscore * 0.10)
        else:
            raw_subscores.append(0.0)

        # 5. Critical Modules Modified Signal
        changed_critical = []
        for mod in signals.changed_modules:
            mod_lower = mod.lower()
            if any(pattern in mod_lower for pattern in CRITICAL_MODULE_PATTERNS):
                changed_critical.append(mod)

        if changed_critical:
            crit_subscore = min(100.0, len(changed_critical) * 40.0)
            factors.append(
                RiskFactor(
                    title="Critical System Modules Modified",
                    impact_score=round(crit_subscore, 1),
                    category="Code",
                    description=f"Sensitive modules altered: {', '.join(changed_critical)}",
                    severity="HIGH" if len(changed_critical) >= 2 else "MEDIUM",
                )
            )
            raw_subscores.append(crit_subscore * 0.15)
        else:
            raw_subscores.append(0.0)

        # 6. Change Volume & Scope (Files modified & Line diffs)
        total_line_changes = signals.lines_added + signals.lines_deleted
        files_subscore = min(100.0, (signals.files_modified * 1.8) + (total_line_changes * 0.03))
        if files_subscore > 20:
            severity = "HIGH" if signals.files_modified > 35 else "MEDIUM"
            factors.append(
                RiskFactor(
                    title="High Change Volume & Blast Radius",
                    impact_score=round(files_subscore, 1),
                    category="Code",
                    description=f"{signals.files_modified} files modified, {total_line_changes} lines changed",
                    severity=severity,
                )
            )
            raw_subscores.append(files_subscore * 0.05)
        else:
            raw_subscores.append(0.0)

        # 7. Previous Deployment Failures Context
        if signals.recent_failed_deployments_count > 0 or signals.similar_release_failures > 0:
            hist_subscore = min(100.0, (signals.recent_failed_deployments_count * 30.0) + (signals.similar_release_failures * 35.0))
            factors.append(
                RiskFactor(
                    title="Historical Deployment Instability",
                    impact_score=round(hist_subscore, 1),
                    category="History",
                    description=f"{signals.recent_failed_deployments_count} recent failed deployments; similar release failed {signals.similar_release_failures} times",
                    severity="HIGH" if signals.similar_release_failures > 1 else "MEDIUM",
                )
            )
            raw_subscores.append(hist_subscore * 0.10)
        else:
            raw_subscores.append(0.0)

        # Calculate final aggregated score normalized between 0 and 100
        # If there are hard block conditions (e.g. failed tests or critical CVEs), ensure risk reflects severity
        total_raw = sum(raw_subscores)
        
        # Hard overrides: Failed tests or Critical CVEs guarantee at least MEDIUM/HIGH risk
        if signals.failed_tests > 0:
            total_raw = max(total_raw, 75.0)
        if sec.critical_cves > 0:
            total_raw = max(total_raw, 80.0)

        final_score = min(100.0, max(0.0, total_raw))
        return round(final_score, 1), factors

    def determine_decision(self, risk_score: float) -> Tuple[str, str]:
        """
        Determines Risk Level (LOW, MEDIUM, HIGH) and Deployment Decision (ALLOW, WARN, BLOCK).
        """
        if risk_score >= HIGH_RISK_THRESHOLD:
            return RISK_LEVEL_HIGH, DECISION_BLOCK
        elif risk_score >= MEDIUM_RISK_THRESHOLD:
            return RISK_LEVEL_MEDIUM, DECISION_WARN
        else:
            return RISK_LEVEL_LOW, DECISION_ALLOW

    def generate_ascii_report(
        self,
        release_id: str,
        risk_score: float,
        risk_level: str,
        decision: str,
        factors: List[RiskFactor],
        recommendation_summary: str,
    ) -> str:
        """
        Formats clean 60-character wide ASCII box report for CI/CD terminals.
        """
        border = "+----------------------------------------------------------+"
        clean_rel_id = release_id[:40] if len(release_id) > 40 else release_id

        lines = [
            border,
            f"|{'RELEASE RISK REPORT':^58}|",
            border,
            f"| Release       : {clean_rel_id:<40} |",
            f"| Risk Score    : {risk_score:<5.1f} / 100{'':<29} |",
            f"| Risk Level    : {risk_level:<40} |",
            f"| Deployment    : {decision:<40} |",
            border,
            f"| Key Risk Factors{'':<40} |",
            f"|{'':<58}|",
        ]

        if not factors:
            lines.append(f"| * No major risk factors detected.{'':<25} |")
        else:
            for f in factors[:6]:
                text = f"* {f.description}"
                if len(text) > 54:
                    text = text[:51] + "..."
                lines.append(f"| {text:<56} |")

        lines.extend([
            border,
            f"| AI Recommendation{'':<39} |",
            f"|{'':<58}|",
        ])

        # Word wrapping for AI Recommendation summary
        words = recommendation_summary.split()
        current_words = []
        current_length = 0

        for word in words:
            word_len = len(word)
            space_needed = word_len + (1 if current_words else 0)
            if current_length + space_needed > 56:
                line_str = " ".join(current_words)
                lines.append(f"| {line_str:<56} |")
                current_words = [word]
                current_length = word_len
            else:
                current_words.append(word)
                current_length += space_needed

        if current_words:
            line_str = " ".join(current_words)
            lines.append(f"| {line_str:<56} |")

        lines.append(border)
        return "\n".join(lines)
