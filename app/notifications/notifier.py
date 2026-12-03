import json
import logging
from typing import Dict, Any, Optional
import requests

logger = logging.getLogger("RiskAnalyzerNotifier")


class NotificationManager:
    """
    Sends notification payloads to Slack/Teams webhooks or prints structured logs when deployment is blocked.
    """

    def __init__(self, webhook_url: Optional[str] = None):
        self.webhook_url = webhook_url

    def notify_release_decision(self, report_dict: Dict[str, Any]) -> bool:
        """
        Triggers alerting webhook if a release decision is BLOCK or WARN.
        """
        release_id = report_dict.get("release_id", "Unknown")
        risk_score = report_dict.get("risk_score", 0.0)
        risk_level = report_dict.get("risk_level", "UNKNOWN")
        decision = report_dict.get("decision", "ALLOW")

        payload = {
            "text": f"🚨 *RELEASE RISK ALERT*: Deployment `{release_id}` is *{decision}* (Score: {risk_score}/100 - {risk_level} Risk)",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"🚨 Release Risk Report: {release_id}",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Risk Score:* {risk_score}/100"},
                        {"type": "mrkdwn", "text": f"*Decision:* {decision}"},
                        {"type": "mrkdwn", "text": f"*Risk Level:* {risk_level}"},
                    ],
                },
            ],
        }

        if self.webhook_url:
            try:
                response = requests.post(
                    self.webhook_url,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=5,
                )
                return response.status_code == 200
            except Exception as e:
                logger.error(f"Failed to deliver webhook notification: {e}")
                return False
        else:
            # Fallback console notification
            print("\n[NOTIFICATION ALERT]")
            print(f"-> Release {release_id} evaluated with Decision: {decision} (Risk Score: {risk_score})")
            return True
