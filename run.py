import sys
import subprocess
import argparse


def main():
    if sys.platform == "win32":
        try:
            if hasattr(sys.stdout, "reconfigure"):
                getattr(sys.stdout, "reconfigure")(encoding="utf-8")
            if hasattr(sys.stderr, "reconfigure"):
                getattr(sys.stderr, "reconfigure")(encoding="utf-8")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="AI DevOps Release Risk Analyzer Runner")
    parser.add_argument("--dashboard", action="store_true", help="Launch Streamlit Web Dashboard")
    parser.add_argument("--cli", action="store_true", help="Run CLI risk evaluator on sample high risk release")
    parser.add_argument("--test", action="store_true", help="Run pytest unit test suite")

    args = parser.parse_args()

    if args.dashboard or (len(sys.argv) == 1):
        print("🚀 Launching Streamlit Web Application Dashboard...")
        subprocess.run([sys.executable, "-m", "streamlit", "run", "app/main.py"], check=True)
    elif args.cli:
        print("🛡️ Running CLI Risk Evaluator on sample payload...")
        subprocess.run([sys.executable, "cli.py", "--file", "sample_data/high_risk_release.json"], check=False)
    elif args.test:
        print("🧪 Running Pytest Test Suite...")
        subprocess.run([sys.executable, "-m", "pytest", "-v"], check=True)


if __name__ == "__main__":
    main()

