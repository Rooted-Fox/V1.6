"""DAST scanner: drives an existing OWASP ZAP instance against a live URL,
optionally authenticated for grey-box testing.

This wrapper only calls ZAP's documented REST API. It assumes ZAP is
already running in daemon mode and pointed at infrastructure you own and
are authorized to test - never point this at a target outside your own
environment.
"""
from __future__ import annotations

import re
import time
from typing import List, Optional

import requests

from models import OwaspCategory, RawFinding
from runtime_settings import get_settings
from scanners.base import BaseScanner

_RISK_TO_SEVERITY = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}

_ALERT_KEYWORDS = {
    OwaspCategory.A10_SSRF: ["server side request forgery", "ssrf"],
    OwaspCategory.A07_AUTH_FAILURES: ["authentication", "session"],
    OwaspCategory.A01_ACCESS_CONTROL: ["access control", "path traversal"],
    OwaspCategory.A03_INJECTION: ["sql injection", "cross site scripting", "command injection"],
    OwaspCategory.A02_CRYPTO_FAILURES: ["tls", "ssl", "certificate", "weak cipher"],
    OwaspCategory.A06_VULNERABLE_COMPONENTS: [
        "outdated", "known vulnerable", "deprecated", "vulnerable js library",
        "retire.js", "end of life", "out of date", "vulnerable library",
    ],
}

_CONTEXT_NAME = "agentic-context"
_AUTH_USER_NAME = "agentic-scan-user"


def _infer_category(alert_name: str) -> OwaspCategory:
    lowered = alert_name.lower()
    for category, keywords in _ALERT_KEYWORDS.items():
        if any(keyword in lowered for keyword in keywords):
            return category
    return OwaspCategory.A05_MISCONFIGURATION


class ZapScanner(BaseScanner):
    """Targets a live URL - configured at construction, not per scan() call.

    auth, if provided, is a dict with: login_url, username_field,
    password_field, username, password, and optionally logged_in_regex /
    logged_out_regex. When set, the scan runs as a logged-in user via
    ZAP's forced-user mode - this is what makes it grey-box rather than
    black-box. None of these credentials are written to this tool's
    database; they're only handed to ZAP's own in-memory session for the
    duration of this scan.
    """

    def __init__(self, target_url: str, auth: Optional[dict] = None):
        self.target_url = target_url
        self.auth = auth
        rt = get_settings()
        self.base = rt["zap_api_url"]
        self.params = {"apikey": rt["zap_api_key"]}
        self._context_id: Optional[str] = None

    def _get(self, path: str, **extra_params):
        response = requests.get(f"{self.base}{path}", params={**self.params, **extra_params}, timeout=30)
        response.raise_for_status()
        return response.json()

    def _message_context(self, message_id: Optional[str]) -> str:
        """Pull the actual HTTP request/response for an alert, so the agent
        reviews real traffic instead of just a one-line description."""
        if not message_id:
            return ""
        try:
            msg = self._get("/JSON/core/view/message/", id=message_id).get("message", {})
        except requests.RequestException:
            return ""
        request_part = f"{msg.get('requestHeader', '')}\n{msg.get('requestBody', '')}"
        response_part = f"{msg.get('responseHeader', '')}\n{msg.get('responseBody', '')}"
        combined = f"--- request ---\n{request_part}\n--- response ---\n{response_part}"
        return combined[:2000]

    def _configure_auth(self) -> None:
        """Sets up a ZAP context + forced user so the spider and active
        scan act as a logged-in user. No-op if no auth was provided."""
        if not self.auth or not self.auth.get("login_url"):
            return

        contexts = self._get("/JSON/context/view/contextList/").get("contextList", [])
        if _CONTEXT_NAME in contexts:
            context_id = self._get("/JSON/context/view/context/", contextName=_CONTEXT_NAME)["context"]["id"]
        else:
            context_id = self._get("/JSON/context/action/newContext/", contextName=_CONTEXT_NAME)["contextId"]

        self._get(
            "/JSON/context/action/includeInContext/",
            contextName=_CONTEXT_NAME,
            regex=re.escape(self.target_url) + ".*",
        )

        username_field = self.auth.get("username_field", "username")
        password_field = self.auth.get("password_field", "password")
        login_request_data = f"{username_field}={{%username%}}&{password_field}={{%password%}}"
        config_params = f"loginUrl={self.auth['login_url']}&loginRequestData={login_request_data}"
        self._get(
            "/JSON/authentication/action/setAuthenticationMethod/",
            contextId=context_id,
            authMethodName="formBasedAuthentication",
            authMethodConfigParams=config_params,
        )

        if self.auth.get("logged_in_regex"):
            self._get(
                "/JSON/authentication/action/setLoggedInIndicator/",
                contextId=context_id,
                loggedInIndicatorRegex=self.auth["logged_in_regex"],
            )
        if self.auth.get("logged_out_regex"):
            self._get(
                "/JSON/authentication/action/setLoggedOutIndicator/",
                contextId=context_id,
                loggedOutIndicatorRegex=self.auth["logged_out_regex"],
            )

        user_id = self._get("/JSON/users/action/newUser/", contextId=context_id, name=_AUTH_USER_NAME)["userId"]
        cred_params = f"username={self.auth['username']}&password={self.auth['password']}"
        self._get(
            "/JSON/users/action/setAuthenticationCredentials/",
            contextId=context_id,
            userId=user_id,
            authCredentialsConfigParams=cred_params,
        )
        self._get("/JSON/users/action/setUserEnabled/", contextId=context_id, userId=user_id, enabled="true")
        self._get("/JSON/forcedUser/action/setForcedUser/", contextId=context_id, userId=user_id)
        self._get("/JSON/forcedUser/action/setForcedUserModeEnabled/", boolean="true")
        self._context_id = context_id

    def _disable_auth(self) -> None:
        """Turns off forced-user mode after the scan so it doesn't linger
        and silently affect some unrelated future scan."""
        if self._context_id is None:
            return
        try:
            self._get("/JSON/forcedUser/action/setForcedUserModeEnabled/", boolean="false")
        except requests.RequestException:
            pass

    def scan(self) -> List[RawFinding]:
        self._configure_auth()
        try:
            self._get("/JSON/spider/action/scan/", url=self.target_url)
            while int(self._get("/JSON/spider/view/status/")["status"]) < 100:
                time.sleep(2)

            scan_id = self._get("/JSON/ascan/action/scan/", url=self.target_url)["scan"]
            while int(self._get("/JSON/ascan/view/status/", scanId=scan_id)["status"]) < 100:
                time.sleep(5)
        finally:
            self._disable_auth()

        alerts = self._get("/JSON/core/view/alerts/", baseurl=self.target_url).get("alerts", [])
        findings: List[RawFinding] = []
        for alert in alerts:
            evidence = self._message_context(alert.get("messageId")) or alert.get("evidence", "")
            findings.append(
                RawFinding(
                    tool="zap",
                    category=_infer_category(alert.get("alert", "")),
                    title=alert.get("alert", "zap finding"),
                    url=alert.get("url"),
                    raw_severity=_RISK_TO_SEVERITY.get(alert.get("risk"), "low"),
                    description=alert.get("description", ""),
                    evidence=evidence,
                )
            )
        return findings
