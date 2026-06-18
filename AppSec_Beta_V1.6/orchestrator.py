"""Runs the DAST scan and stamps every finding with an app name. This is
deliberately the only thing a scan does - it never touches the Anthropic
API, so no API key is required to run it. AI triage is a separate,
explicitly approved step - see triage_runner.py.
"""
from __future__ import annotations

from typing import List, Optional
from urllib.parse import urlparse

from default_creds import check_default_credentials
from models import RawFinding
from pending_store import PendingFindingsStore
from scanners.zap_scanner import ZapScanner


def _default_app_name(target_url: str) -> str:
    """Falls back to the hostname when no app name is given explicitly."""
    return urlparse(target_url).hostname or target_url


class Orchestrator:
    def __init__(
        self,
        target_url: str,
        app_name: Optional[str] = None,
        auth: Optional[dict] = None,
        check_default_creds: bool = False,
    ):
        self.target_url = target_url
        self.app_name = app_name or _default_app_name(target_url)
        self.auth = auth
        self.check_default_creds = check_default_creds
        self.pending_store = PendingFindingsStore()
        self.scanner = ZapScanner(target_url, auth=auth)

    def scan(self) -> List[RawFinding]:
        """Spiders + actively scans target_url (as a logged-in user if auth
        was provided), optionally checks default credentials on the same
        login form, tags every finding with app_name, and queues them for
        triage. No Claude calls happen here."""
        findings = self.scanner.scan()

        if self.check_default_creds and self.auth and self.auth.get("login_url"):
            findings.extend(
                check_default_credentials(
                    login_url=self.auth["login_url"],
                    username_field=self.auth.get("username_field", "username"),
                    password_field=self.auth.get("password_field", "password"),
                    logged_in_indicator=self.auth.get("logged_in_regex"),
                )
            )

        for finding in findings:
            finding.app_name = self.app_name
        self.pending_store.save_many(findings)
        return findings
