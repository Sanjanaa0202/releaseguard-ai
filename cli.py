import sys
import os
import json
import argparse
from typing import Dict, Any

from app.core.models import ReleaseSignals
from app.core.risk_calculator import RiskCalculator
from app.core.ai_explainer import AIExplainer
from app.storage.db import DatabaseManager
from app.notifications.notifier import NotificationManager


def main():
    if sys.platform == "win32":
        try:
            if hasattr(sys.stdout, "reconfigure"):
                getattr(sys.stdout, "reconfigure")(encoding="utf-8")
            if hasattr(sys.stderr, "reconfigure"):
                getattr(sys.stderr, "reconfigure")(encoding="utf-8")
        except Exception:
            pass

    parser = argparse.ArgumentParser(
        description="AI DevOps Release Risk Analyzer CLI - Gatekeeper for CI/CD Pipelines"
    )
    parser.add_argument(
        "--file",
        "-f",
        type=str,
        default="sample_data/high_risk_release.json",
        help="Path to release signals payload JSON file",
    )
    parser.add_argument(
        "--threshold",
        "-t",
        type=float,
        default=75.0,
        help="Risk score threshold to block deployment (default: 75.0)",
    )
    parser.add_argument(
        "--webhook",
        "-w",
        type=str,
        default=None,
        help="Slack/Webhook URL for release alert notifications",
    )
    parser.add_argument(
        "--output-json",
        "-o",
        type=str,
        default=None,
        help="Path to save output report JSON",
    )

    args = parser.parse_args()

    # Load JSON file or fallback to sample high risk release payload
    file_path = args.file
    if not os.path.exists(file_path):
        print(f"Error: Release payload file '{file_path}' not found.", file=sys.stderr)
        sys.exit(2)

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
        signals = ReleaseSignals(**raw_data)
    except Exception as e:
        print(f"Error parsing release payload JSON: {e}", file=sys.stderr)
        sys.exit(2)

    # Initialize Engine Components
    calculator = RiskCalculator()
    explainer = AIExplainer()
    db_manager = DatabaseManager()
    notifier = NotificationManager(webhook_url=args.webhook)

    # 1. Calculate Risk Score & Factors
    risk_score, factors = calculator.evaluate_signals(signals)
    risk_level, decision = calculator.determine_decision(risk_score)

    # Override decision if custom CLI threshold is breached
    if risk_score >= args.threshold:
        decision = "BLOCK"

    # 2. Generate AI Explanation & Remediation Advice
    ai_recommendation = explainer.generate_explanation(
        signals=signals,
        risk_score=risk_score,
        risk_level=risk_level,
        decision=decision,
        factors=factors,
    )

    # 3. Generate ASCII Banner Report
    ascii_banner = calculator.generate_ascii_report(
        release_id=signals.release_id,
        risk_score=risk_score,
        risk_level=risk_level,
        decision=decision,
        factors=factors,
        recommendation_summary=ai_recommendation.summary,
    )

    # Print ASCII Report to stdout
    print("\n" + ascii_banner + "\n")

    # Assemble complete report dictionary
    report_dict = {
        "release_id": signals.release_id,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "decision": decision,
        "signals": signals.model_dump(),
        "key_risk_factors": [f.model_dump() for f in factors],
        "ai_recommendation": ai_recommendation.model_dump(),
    }

    # Save to SQLite Database
    try:
        db_manager.save_release_report(report_dict)
    except Exception as e:
        print(f"Warning: Failed to persist to DB: {e}")

    # Output JSON file if requested
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(report_dict, f, indent=2)
        print(f"Report saved to: {args.output_json}")

    # Notify team if deployment is BLOCKED or WARN
    if decision in ["BLOCK", "WARN"]:
        notifier.notify_release_decision(report_dict)

    # 4. Exit Code Handling for CI/CD Pipelines
    if decision == "BLOCK":
        print(f"\n❌ PIPELINE HALTED: Release {signals.release_id} blocked due to High Risk (Score: {risk_score}/100 >= {args.threshold}).")
        sys.exit(1)
    else:
        print(f"\n✅ PIPELINE CLEARED: Release {signals.release_id} approved for deployment (Score: {risk_score}/100).")
        sys.exit(0)


if __name__ == "__main__":
    main()
