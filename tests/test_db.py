import os
import tempfile
import pytest
from app.storage.db import DatabaseManager


@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = DatabaseManager(db_path=path)
    yield db
    if os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


def test_db_initialization_and_report_saving(temp_db):
    report_dict = {
        "release_id": "v1.2.3",
        "timestamp": "2026-08-20T12:00:00",
        "risk_score": 82.5,
        "risk_level": "HIGH",
        "decision": "BLOCK",
        "signals": {
            "files_modified": 10,
            "failed_tests": 2,
            "security": {"critical_cves": 1},
        },
    }

    temp_db.save_release_report(report_dict)

    recent = temp_db.get_recent_releases(limit=5)
    assert len(recent) == 1
    assert recent[0]["release_id"] == "v1.2.3"
    assert recent[0]["risk_score"] == 82.5


def test_db_historical_metrics(temp_db):
    metrics = temp_db.get_historical_metrics()
    assert metrics["total_releases"] == 0
    assert metrics["success_rate_pct"] == 100.0

    report1 = {
        "release_id": "v1.0.0",
        "risk_score": 20.0,
        "risk_level": "LOW",
        "decision": "ALLOW",
    }
    report2 = {
        "release_id": "v1.0.1",
        "risk_score": 85.0,
        "risk_level": "HIGH",
        "decision": "BLOCK",
    }

    temp_db.save_release_report(report1)
    temp_db.save_release_report(report2)

    metrics = temp_db.get_historical_metrics()
    assert metrics["total_releases"] == 2
    assert metrics["blocked_releases"] == 1
    assert metrics["avg_risk_score"] == 52.5
    assert metrics["success_rate_pct"] == 50.0
