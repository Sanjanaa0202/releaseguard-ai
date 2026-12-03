import os
from typing import List
from app.config import GEMINI_MODEL
from app.core.models import ReleaseSignals, RiskFactor, AIRecommendation

try:
    from google import genai
    from google.genai import types
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False


class AIExplainer:
    """
    AI Explanation Engine.
    Uses Google Gemini API when API key is configured, or an intelligent local fallback synthesizer.
    """

    def __init__(self):
        self.api_key = os.environ.get("GEMINI_API_KEY")
        self.client = None
        if self.api_key and GENAI_AVAILABLE:
            try:
                self.client = genai.Client(api_key=self.api_key)
            except Exception:
                self.client = None

    def generate_explanation(
        self,
        signals: ReleaseSignals,
        risk_score: float,
        risk_level: str,
        decision: str,
        factors: List[RiskFactor],
    ) -> AIRecommendation:
        """
        Generates human-readable risk explanation and step-by-step remediation steps.
        """
        # Try Live Gemini LLM if key & client available
        if self.client:
            try:
                prompt = self._build_prompt(signals, risk_score, risk_level, decision, factors)
                response = self.client.models.generate_content(
                    model=GEMINI_MODEL,
                    contents=prompt,
                )
                if response and response.text:
                    parsed = self._parse_llm_response(response.text)
                    parsed.is_llm_generated = True
                    return parsed
            except Exception as e:
                # Fall through to offline heuristic engine on network/API failure
                pass

        # Local Offline AI Synthesizer
        return self._generate_offline_recommendation(signals, risk_score, risk_level, decision, factors)

    def _build_prompt(
        self,
        signals: ReleaseSignals,
        risk_score: float,
        risk_level: str,
        decision: str,
        factors: List[RiskFactor],
    ) -> str:
        factors_text = "\n".join([f"- {f.title}: {f.description} (Impact: {f.impact_score})" for f in factors])
        return f"""You are an expert DevOps Release Risk AI Advisor.
Analyze this release and provide concise, actionable remediation advice.

RELEASE METRICS:
- Release ID: {signals.release_id}
- Risk Score: {risk_score}/100
- Risk Level: {risk_level}
- Pipeline Decision: {decision}
- Modified Files: {signals.files_modified}
- Test Coverage: {signals.test_coverage_pct}% (Previous: {signals.previous_test_coverage_pct}%)
- Failed Tests: {signals.failed_tests}
- Security CVEs: {signals.security.critical_cves} Critical, {signals.security.high_cves} High
- Code Quality Issues: {signals.code_quality.sonarqube_bugs} bugs, {signals.code_quality.code_smells} smells
- Changed Modules: {', '.join(signals.changed_modules)}

KEY RISK FACTORS:
{factors_text}

Provide response in this exact format:
SUMMARY: <1-2 concise sentences summarizing why the release was flagged and overall risk>
ACTIONABLE STEPS:
1. <Step 1>
2. <Step 2>
3. <Step 3>
ROLLBACK PLAN: <1 sentence rollback strategy if deployed>
"""

    def _parse_llm_response(self, text: str) -> AIRecommendation:
        lines = text.strip().splitlines()
        summary = ""
        steps: List[str] = []
        rollback = ""
        current_section = None

        for line in lines:
            line_str = line.strip()
            if line_str.startswith("SUMMARY:"):
                summary = line_str.replace("SUMMARY:", "").strip()
                current_section = "summary"
            elif line_str.startswith("ACTIONABLE STEPS:"):
                current_section = "steps"
            elif line_str.startswith("ROLLBACK PLAN:"):
                rollback = line_str.replace("ROLLBACK PLAN:", "").strip()
                current_section = "rollback"
            elif current_section == "steps" and (line_str.startswith("-") or line_str.startswith("•") or line_str[0:2].isdigit()):
                clean_step = line_str.lstrip("1234567890.-• ").strip()
                if clean_step:
                    steps.append(clean_step)
            elif current_section == "summary" and not summary:
                summary = line_str

        if not summary:
            summary = text[:200]
        if not steps:
            steps = ["Review build pipeline logs", "Address high-priority risk factors before re-triggering deployment"]
        if not rollback:
            rollback = "Revert git commit and restore previous stable deployment image."

        return AIRecommendation(
            summary=summary,
            actionable_steps=steps,
            rollback_plan=rollback,
            is_llm_generated=True,
        )

    def _generate_offline_recommendation(
        self,
        signals: ReleaseSignals,
        risk_score: float,
        risk_level: str,
        decision: str,
        factors: List[RiskFactor],
    ) -> AIRecommendation:
        steps: List[str] = []

        if signals.failed_tests > 0:
            steps.append(f"Fix {signals.failed_tests} failing unit/integration tests before re-attempting release.")
        if signals.security.critical_cves > 0:
            steps.append(f"Remediation required: Patch {signals.security.critical_cves} critical CVE security vulnerabilities reported by Trivy scan.")
        if signals.test_coverage_pct < signals.previous_test_coverage_pct:
            drop = signals.previous_test_coverage_pct - signals.test_coverage_pct
            steps.append(f"Increase test coverage by {drop:.1f}% to meet previous baseline of {signals.previous_test_coverage_pct:.1f}%.")
        if signals.code_quality.sonarqube_bugs > 0:
            steps.append(f"Resolve {signals.code_quality.sonarqube_bugs} SonarQube bug(s) in changed source code.")
        if any("auth" in m.lower() or "payment" in m.lower() for m in signals.changed_modules):
            steps.append("Request secondary code review sign-off for critical Auth/Payment module modifications.")

        if not steps:
            steps = ["Release meets all baseline quality & safety criteria. Ready for automated CD pipeline."]

        summary_text = (
            f"Release {signals.release_id} has been evaluated with a risk score of {risk_score:.1f}/100 ({risk_level} Risk). "
            f"Deployment decision is {decision} due to {len(factors)} key risk factor(s)."
        )

        rollback_plan = "Perform zero-downtime rollback to previous release tag using `kubectl rollout undo deployment`."

        return AIRecommendation(
            summary=summary_text,
            actionable_steps=steps,
            rollback_plan=rollback_plan,
            is_llm_generated=False,
        )
