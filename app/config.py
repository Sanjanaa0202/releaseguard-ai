import os
from typing import Dict, List

# Risk Threshold Constants
HIGH_RISK_THRESHOLD = 75.0
MEDIUM_RISK_THRESHOLD = 45.0

# Deployment Decision Actions
DECISION_ALLOW = "ALLOW"
DECISION_WARN = "WARN"
DECISION_BLOCK = "BLOCK"

# Risk Levels
RISK_LEVEL_LOW = "LOW"
RISK_LEVEL_MEDIUM = "MEDIUM"
RISK_LEVEL_HIGH = "HIGH"

# Critical Module Patterns
CRITICAL_MODULE_PATTERNS = [
    "auth", "authentication", "security", "payment", "billing",
    "checkout", "finance", "core", "database", "migrations", "crypto"
]

# Scoring Weights for Signals (Sum to 1.0)
SIGNAL_WEIGHTS: Dict[str, float] = {
    "test_coverage_drop": 0.15,
    "failed_tests": 0.20,
    "critical_security_issues": 0.20,
    "code_quality_issues": 0.10,
    "critical_modules_changed": 0.15,
    "files_modified_count": 0.05,
    "previous_failures_count": 0.10,
    "commit_frequency_spike": 0.05,
}

# SQLite DB Path
DB_PATH = os.environ.get("RISK_ANALYZER_DB", "release_history.db")

# LLM Config
GEMINI_MODEL = "gemini-2.5-flash"
