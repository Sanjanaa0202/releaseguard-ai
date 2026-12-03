import sqlite3
import json
from typing import List, Dict, Any, Optional
from app.config import DB_PATH


class DatabaseManager:
    """
    SQLite Database Manager for tracking release risk history and deployment outcomes.
    """

    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self):
        return sqlite3.connect(self.db_path)

    def _init_db(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS release_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    release_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    risk_level TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    files_modified INTEGER,
                    failed_tests INTEGER,
                    critical_cves INTEGER,
                    report_json TEXT NOT NULL
                )
            """)
            conn.commit()

    def save_release_report(self, report_dict: Dict[str, Any]):
        """
        Saves a evaluated release report into SQLite history.
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO release_history (
                    release_id, timestamp, risk_score, risk_level, decision,
                    files_modified, failed_tests, critical_cves, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_dict.get("release_id", "v1.0.0"),
                    report_dict.get("timestamp", ""),
                    report_dict.get("risk_score", 0.0),
                    report_dict.get("risk_level", "LOW"),
                    report_dict.get("decision", "ALLOW"),
                    report_dict.get("signals", {}).get("files_modified", 0),
                    report_dict.get("signals", {}).get("failed_tests", 0),
                    report_dict.get("signals", {}).get("security", {}).get("critical_cves", 0),
                    json.dumps(report_dict),
                ),
            )
            conn.commit()

    def get_recent_releases(self, limit: int = 15) -> List[Dict[str, Any]]:
        """
        Retrieves recent release reports.
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT report_json FROM release_history ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            rows = cursor.fetchall()
            return [json.loads(row[0]) for row in rows]

    def get_historical_metrics(self) -> Dict[str, Any]:
        """
        Calculates release stats: total releases, block count, avg risk score, success rate.
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*), AVG(risk_score), SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) FROM release_history")
            row = cursor.fetchone()
            total = row[0] or 0
            avg_score = row[1] or 0.0
            blocked = row[2] or 0

            success_rate = 100.0 if total == 0 else max(0.0, round(((total - blocked) / total) * 100, 1))

            return {
                "total_releases": total,
                "avg_risk_score": round(avg_score, 1),
                "blocked_releases": blocked,
                "success_rate_pct": success_rate,
            }
