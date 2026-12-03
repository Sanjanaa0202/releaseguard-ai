import os
import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from app.core.models import ReleaseSignals, SecurityVulnerabilitySummary, CodeQualitySummary
from app.core.risk_calculator import RiskCalculator
from app.core.ai_explainer import AIExplainer
from app.storage.db import DatabaseManager

# Page Configuration
st.set_page_config(
    page_title="AI DevOps Release Risk Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for Dark Modern Glassmorphism Aesthetic
CUSTOM_CSS = """
<style>
    /* Dark Theme Core Styles */
    .stApp {
        background-color: #0d1117;
        color: #c9d1d9;
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    }
    
    /* Header Card */
    .header-card {
        background: linear-gradient(135deg, #1f242d 0%, #161b22 100%);
        border: 1px solid #30363d;
        border-radius: 12px;
        padding: 24px;
        margin-bottom: 24px;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.4);
    }
    
    .header-title {
        font-size: 2.2rem;
        font-weight: 800;
        background: linear-gradient(90deg, #58a6ff 0%, #bc8cff 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 8px;
    }
    
    /* Risk Badges */
    .badge-high {
        background-color: rgba(248, 81, 73, 0.15);
        color: #f85149;
        border: 1px solid #f85149;
        padding: 6px 16px;
        border-radius: 20px;
        font-weight: 700;
        display: inline-block;
    }
    
    .badge-medium {
        background-color: rgba(210, 153, 34, 0.15);
        color: #d29922;
        border: 1px solid #d29922;
        padding: 6px 16px;
        border-radius: 20px;
        font-weight: 700;
        display: inline-block;
    }
    
    .badge-low {
        background-color: rgba(63, 185, 80, 0.15);
        color: #3fb950;
        border: 1px solid #3fb950;
        padding: 6px 16px;
        border-radius: 20px;
        font-weight: 700;
        display: inline-block;
    }
    
    /* Glass Metric Card */
    .metric-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 16px;
        text-align: center;
    }
    
    .metric-value {
        font-size: 2rem;
        font-weight: 800;
        color: #58a6ff;
    }
    
    .metric-label {
        font-size: 0.85rem;
        color: #8b949e;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }

    /* Risk Factor Item */
    .factor-item {
        background: #161b22;
        border-left: 4px solid #f85149;
        border-radius: 6px;
        padding: 12px 16px;
        margin-bottom: 10px;
    }
    
    .factor-item-med {
        border-left-color: #d29922;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


@st.cache_resource
def get_services():
    return RiskCalculator(), AIExplainer(), DatabaseManager()


calculator, explainer, db_manager = get_services()


def load_sample_file(path: str) -> dict:
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def main():
    # Sidebar Controls
    st.sidebar.image("https://img.icons8.com/color/96/shield.png", width=64)
    st.sidebar.title("DevOps Gatekeeper")
    st.sidebar.markdown("---")

    app_mode = st.sidebar.radio(
        "Navigation",
        ["🔍 Live Risk Analyzer", "🧪 Signal Simulator", "📊 Release Analytics", "⚙️ Integration Setup"],
    )

    st.sidebar.markdown("---")
    st.sidebar.subheader("Quick Load Payload")
    sample_choice = st.sidebar.selectbox(
        "Choose Preset Scenario",
        ["High Risk (Blocked)", "Medium Risk (Warning)", "Low Risk (Allowed)"],
    )

    sample_map = {
        "High Risk (Blocked)": "sample_data/high_risk_release.json",
        "Medium Risk (Warning)": "sample_data/medium_risk_release.json",
        "Low Risk (Allowed)": "sample_data/low_risk_release.json",
    }
    current_sample = load_sample_file(sample_map[sample_choice])

    if app_mode == "🔍 Live Risk Analyzer":
        render_live_analyzer(current_sample)
    elif app_mode == "🧪 Signal Simulator":
        render_signal_simulator(current_sample)
    elif app_mode == "📊 Release Analytics":
        render_analytics()
    elif app_mode == "⚙️ Integration Setup":
        render_integration_setup()


def render_live_analyzer(sample_payload: dict):
    st.markdown(
        """
        <div class="header-card">
            <div class="header-title">🛡️ AI DevOps Release Risk Analyzer</div>
            <p style="color: #8b949e;">Multi-Signal Automated Release Gatekeeper & Risk Scoring Engine</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not sample_payload:
        st.warning("No release payload loaded.")
        return

    signals = ReleaseSignals(**sample_payload)
    risk_score, factors = calculator.evaluate_signals(signals)
    risk_level, decision = calculator.determine_decision(risk_score)

    ai_recommendation = explainer.generate_explanation(
        signals=signals,
        risk_score=risk_score,
        risk_level=risk_level,
        decision=decision,
        factors=factors,
    )

    # Executive Summary Cards
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Release Tag</div>
                <div class="metric-value" style="font-size: 1.5rem;">{signals.release_id}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col2:
        score_color = "#f85149" if risk_score >= 75 else ("#d29922" if risk_score >= 45 else "#3fb950")
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Risk Score</div>
                <div class="metric-value" style="color: {score_color};">{risk_score:.0f} / 100</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col3:
        badge_cls = "badge-high" if risk_level == "HIGH" else ("badge-medium" if risk_level == "MEDIUM" else "badge-low")
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Risk Level</div>
                <div style="margin-top: 8px;"><span class="{badge_cls}">{risk_level}</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col4:
        decision_cls = "badge-high" if decision == "BLOCK" else ("badge-medium" if decision == "WARN" else "badge-low")
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Pipeline Decision</div>
                <div style="margin-top: 8px;"><span class="{decision_cls}">{decision} DEPLOYMENT</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<br>", unsafe_allow_html=True)

    # Two Column Layout: Gauge Chart & Signal Radar
    c1, c2 = st.columns([1, 1])

    with c1:
        st.subheader("🎯 Risk Gauge")
        fig_gauge = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=risk_score,
                domain={"x": [0, 1], "y": [0, 1]},
                title={"text": "Release Risk Level", "font": {"color": "#c9d1d9", "size": 18}},
                gauge={
                    "axis": {"range": [0, 100], "tickcolor": "#c9d1d9"},
                    "bar": {"color": score_color},
                    "steps": [
                        {"range": [0, 45], "color": "rgba(63, 185, 80, 0.2)"},
                        {"range": [45, 75], "color": "rgba(210, 153, 34, 0.2)"},
                        {"range": [75, 100], "color": "rgba(248, 81, 73, 0.2)"},
                    ],
                    "threshold": {
                        "line": {"color": "#f85149", "width": 4},
                        "thickness": 0.75,
                        "value": 75,
                    },
                },
            )
        )
        fig_gauge.update_layout(
            paper_bgcolor="#161b22",
            plot_bgcolor="#161b22",
            font={"color": "#c9d1d9"},
            height=280,
            margin=dict(l=20, r=20, t=30, b=20),
        )
        st.plotly_chart(fig_gauge, use_container_width=True)

    with c2:
        st.subheader("📡 Multi-Signal Breakdown")
        radar_categories = [
            "Test Coverage Drop",
            "Failed Tests",
            "Security CVEs",
            "Code Smells",
            "Critical Modules",
            "Files Modified",
        ]

        coverage_impact = max(0.0, signals.previous_test_coverage_pct - signals.test_coverage_pct) * 2.0
        failed_test_impact = min(100.0, signals.failed_tests * 20.0)
        cve_impact = min(100.0, (signals.security.critical_cves * 40.0) + (signals.security.high_cves * 15.0))
        smell_impact = min(100.0, signals.code_quality.code_smells * 2.0)
        module_impact = len(signals.changed_modules) * 30.0
        files_impact = min(100.0, signals.files_modified * 2.5)

        radar_values = [
            coverage_impact,
            failed_test_impact,
            cve_impact,
            smell_impact,
            module_impact,
            files_impact,
        ]

        fig_radar = go.Figure(
            data=go.Scatterpolar(
                r=radar_values,
                theta=radar_categories,
                fill="toself",
                fillcolor="rgba(88, 166, 255, 0.3)",
                line=dict(color="#58a6ff"),
            )
        )
        fig_radar.update_layout(
            polar=dict(
                radialaxis=dict(visible=True, range=[0, 100], color="#8b949e"),
                bgcolor="#161b22",
            ),
            paper_bgcolor="#161b22",
            font=dict(color="#c9d1d9"),
            height=280,
            margin=dict(l=40, r=40, t=20, b=20),
        )
        st.plotly_chart(fig_radar, use_container_width=True)

    # Key Risk Factors & AI Remediation Section
    st.markdown("---")
    t1, t2, t3 = st.tabs(["⚠️ Key Risk Factors", "🤖 AI Remediation Plan", "📄 Full ASCII Report"])

    with t1:
        st.subheader("Identified Key Risk Drivers")
        if not factors:
            st.success("No critical risk factors detected for this release!")
        else:
            for factor in factors:
                border_color = "factor-item" if factor.severity == "HIGH" else "factor-item factor-item-med"
                st.markdown(
                    f"""
                    <div class="{border_color}">
                        <div style="font-weight: 700; font-size: 1.1rem; color: #f85149;">
                            {factor.title} <span style="font-size: 0.85rem; color: #8b949e;">(Impact Score: {factor.impact_score}/100)</span>
                        </div>
                        <div style="color: #c9d1d9; margin-top: 4px;">{factor.description}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    with t2:
        st.subheader("AI Release Engineer Recommendations")
        is_llm = ai_recommendation.is_llm_generated
        llm_badge = "🔥 Gemini 2.5 LLM" if is_llm else "⚙️ Local Fallback AI Rules Engine"
        st.caption(f"Generated by: **{llm_badge}**")

        st.info(f"**Executive Summary:** {ai_recommendation.summary}")

        st.markdown("#### 📋 Prioritized Action Items:")
        for idx, step in enumerate(ai_recommendation.actionable_steps, 1):
            st.markdown(f"**{idx}.** {step}")

        if ai_recommendation.rollback_plan:
            st.warning(f"**Rollback Strategy:** {ai_recommendation.rollback_plan}")

    with t3:
        st.subheader("CI/CD ASCII Terminal Output")
        ascii_text = calculator.generate_ascii_report(
            release_id=signals.release_id,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            factors=factors,
            recommendation_summary=ai_recommendation.summary,
        )
        st.code(ascii_text, language="text")


def render_signal_simulator(initial_payload: dict):
    st.subheader("🧪 Release Signal What-If Simulator")
    st.markdown("Modify any signal in real time to observe instant risk score and pipeline decision recalculations.")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("#### 🧪 Test & Quality Signals")
        coverage_pct = st.slider("Test Coverage (%)", 0.0, 100.0, float(initial_payload.get("test_coverage_pct", 61.0)))
        prev_coverage_pct = st.slider("Previous Coverage (%)", 0.0, 100.0, float(initial_payload.get("previous_test_coverage_pct", 78.0)))
        failed_tests = st.number_input("Failed Tests Count", 0, 50, int(initial_payload.get("failed_tests", 5)))
        sonarqube_bugs = st.number_input("SonarQube Bugs", 0, 20, int(initial_payload.get("code_quality", {}).get("sonarqube_bugs", 3)))

    with col2:
        st.markdown("#### 🛡️ Security & Scope Signals")
        critical_cves = st.number_input("Critical Security CVEs (Trivy)", 0, 20, int(initial_payload.get("security", {}).get("critical_cves", 1)))
        high_cves = st.number_input("High Security CVEs", 0, 20, int(initial_payload.get("security", {}).get("high_cves", 4)))
        files_modified = st.slider("Files Modified", 1, 100, int(initial_payload.get("files_modified", 39)))
        standard_modules = ["auth", "payment", "billing", "user", "notifications", "logging", "analytics", "core", "utils"]
        payload_modules = initial_payload.get("changed_modules", ["auth", "payment"])
        all_module_options = list(dict.fromkeys(standard_modules + payload_modules))
        default_selected_modules = [m for m in payload_modules if m in all_module_options]

        modules = st.multiselect(
            "Changed Modules",
            options=all_module_options,
            default=default_selected_modules,
        )

    # Build simulated ReleaseSignals instance
    sim_signals = ReleaseSignals(
        release_id=initial_payload.get("release_id", "v2.4.1-sim"),
        files_modified=files_modified,
        lines_added=files_modified * 30,
        lines_deleted=files_modified * 10,
        changed_modules=modules,
        test_coverage_pct=coverage_pct,
        previous_test_coverage_pct=prev_coverage_pct,
        failed_tests=failed_tests,
        security=SecurityVulnerabilitySummary(
            critical_cves=critical_cves,
            high_cves=high_cves,
        ),
        code_quality=CodeQualitySummary(
            sonarqube_bugs=sonarqube_bugs,
        ),
    )

    risk_score, factors = calculator.evaluate_signals(sim_signals)
    risk_level, decision = calculator.determine_decision(risk_score)

    st.markdown("---")
    st.subheader("⚡ Real-Time Recalculated Outcome")

    res_col1, res_col2, res_col3 = st.columns(3)
    res_col1.metric("Calculated Risk Score", f"{risk_score:.1f} / 100")
    res_col2.metric("Risk Level", risk_level)
    res_col3.metric("Pipeline Decision", decision)

    if decision == "BLOCK":
        st.error(f"❌ PIPELINE BLOCKED! Score of {risk_score:.1f} exceeds safety threshold (75.0).")
    elif decision == "WARN":
        st.warning(f"⚠️ PIPELINE WARNING: Score of {risk_score:.1f} indicates elevated risk.")
    else:
        st.success(f"✅ PIPELINE ALLOWED: Score of {risk_score:.1f} is within safe operational limits.")


def render_analytics():
    st.subheader("📊 Deployment Risk Analytics & History")
    metrics = db_manager.get_historical_metrics()

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Analyzed Releases", metrics["total_releases"])
    m2.metric("Average Risk Score", f"{metrics['avg_risk_score']} / 100")
    m3.metric("Blocked Releases", metrics["blocked_releases"])
    m4.metric("Deployment Success Rate", f"{metrics['success_rate_pct']}%")

    recent = db_manager.get_recent_releases(limit=20)
    if recent:
        df = pd.DataFrame(
            [
                {
                    "Release ID": r["release_id"],
                    "Risk Score": r["risk_score"],
                    "Risk Level": r["risk_level"],
                    "Decision": r["decision"],
                    "Timestamp": r.get("timestamp", ""),
                }
                for r in recent
            ]
        )
        st.markdown("#### Recent Release Audit Log")
        st.dataframe(df, use_container_width=True)

        fig_trend = px.line(
            df,
            x="Release ID",
            y="Risk Score",
            title="Release Risk Trend Over Time",
            markers=True,
            color_discrete_sequence=["#58a6ff"],
        )
        fig_trend.update_layout(paper_bgcolor="#161b22", plot_bgcolor="#161b22", font=dict(color="#c9d1d9"))
        st.plotly_chart(fig_trend, use_container_width=True)
    else:
        st.info("No historical releases recorded yet. Run `cli.py` or trigger evaluations to build history.")


def render_integration_setup():
    st.subheader("⚙️ CI/CD Pipeline Integration Setup")
    st.markdown(
        """
        Integrate the **AI Release Risk Analyzer** directly into your GitHub Actions workflow or GitLab CI pipeline.
        The analyzer acts as a **Quality Gate** before deployment steps.
        """
    )

    st.markdown("#### 1. GitHub Actions Workflow Snippet (`.github/workflows/risk-analysis.yml`)")
    gh_actions_code = """name: AI Release Risk Analyzer Gate

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  risk-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.10'

      - name: Install Dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -r requirements.txt

      - name: Run Pytest & Generate Coverage
        run: |
          pytest --junitxml=pytest_report.xml --cov=. --cov-report=json || true

      - name: Run AI Release Risk Analyzer CLI
        env:
          GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
        run: |
          python cli.py --file sample_data/high_risk_release.json --threshold 75.0
"""
    st.code(gh_actions_code, language="yaml")

    st.markdown("#### 2. Local CLI Usage Command")
    st.code("python cli.py --file sample_data/high_risk_release.json --threshold 75.0", language="bash")


if __name__ == "__main__":
    main()
