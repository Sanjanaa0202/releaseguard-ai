import pytest
from app.core.models import ReleaseSignals, SecurityVulnerabilitySummary, CodeQualitySummary
from app.core.risk_calculator import RiskCalculator
from app.core.ai_explainer import AIExplainer


def test_high_risk_scoring():
    calculator = RiskCalculator()
    signals = ReleaseSignals(
        release_id="v2.4.1",
        files_modified=39,
        test_coverage_pct=61.0,
        previous_test_coverage_pct=78.0,
        failed_tests=5,
        changed_modules=["auth", "payment"],
        security=SecurityVulnerabilitySummary(critical_cves=1, high_cves=4),
        code_quality=CodeQualitySummary(sonarqube_bugs=3),
    )

    risk_score, factors = calculator.evaluate_signals(signals)
    risk_level, decision = calculator.determine_decision(risk_score)

    assert risk_score >= 75.0
    assert risk_level == "HIGH"
    assert decision == "BLOCK"
    assert len(factors) >= 3


def test_low_risk_scoring():
    calculator = RiskCalculator()
    signals = ReleaseSignals(
        release_id="v2.3.9",
        files_modified=2,
        test_coverage_pct=95.0,
        previous_test_coverage_pct=94.0,
        failed_tests=0,
        changed_modules=["utils"],
        security=SecurityVulnerabilitySummary(critical_cves=0, high_cves=0),
        code_quality=CodeQualitySummary(sonarqube_bugs=0),
    )

    risk_score, factors = calculator.evaluate_signals(signals)
    risk_level, decision = calculator.determine_decision(risk_score)

    assert risk_score < 45.0
    assert risk_level == "LOW"
    assert decision == "ALLOW"


def test_ai_explainer_fallback():
    explainer = AIExplainer()
    signals = ReleaseSignals(release_id="v1.0.0", failed_tests=2)
    recommendation = explainer.generate_explanation(
        signals=signals,
        risk_score=80.0,
        risk_level="HIGH",
        decision="BLOCK",
        factors=[],
    )

    assert recommendation.summary is not None
    assert len(recommendation.actionable_steps) > 0
    assert "Fix 2 failing unit/integration tests" in recommendation.actionable_steps[0]


def test_ascii_report_line_widths():
    calculator = RiskCalculator()
    signals = ReleaseSignals(
        release_id="v2.4.1",
        files_modified=39,
        test_coverage_pct=61.0,
        previous_test_coverage_pct=78.0,
        failed_tests=5,
        changed_modules=["auth", "payment"],
        security=SecurityVulnerabilitySummary(critical_cves=1, high_cves=4),
        code_quality=CodeQualitySummary(sonarqube_bugs=3),
    )
    score, factors = calculator.evaluate_signals(signals)
    level, decision = calculator.determine_decision(score)
    report = calculator.generate_ascii_report(
        release_id=signals.release_id,
        risk_score=score,
        risk_level=level,
        decision=decision,
        factors=factors,
        recommendation_summary="Release v2.4.1 has been evaluated with a high risk score. Deployment decision is BLOCK.",
    )

    lines = report.splitlines()
    for i, line in enumerate(lines):
        assert len(line) == 60, f"Line {i} length is {len(line)}, expected 60: '{line}'"


def test_decision_thresholds():
    calculator = RiskCalculator()
    level, decision = calculator.determine_decision(20.0)
    assert level == "LOW" and decision == "ALLOW"

    level, decision = calculator.determine_decision(50.0)
    assert level == "MEDIUM" and decision == "WARN"

    level, decision = calculator.determine_decision(85.0)
    assert level == "HIGH" and decision == "BLOCK"

