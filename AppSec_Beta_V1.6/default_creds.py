"""Checks a login form against a short, well-known set of classic default
username/password pairs (admin/admin, root/toor, and similar) - the same
check that's standard in CIS benchmarks and basic security reviews. This
is not a wordlist or brute-force tool: the list is short and limited to
generic defaults, every attempt targets only the login URL you configure
for your own application, and there's a delay between attempts.

A logged_in_indicator is required to run this check at all - without one,
there's no reliable way to tell a successful login from a failed one from
the response alone, and guessing risks false positives.
"""
from __future__ import annotations

import time
from typing import List, Optional

import requests

from models import OwaspCategory, RawFinding

DEFAULT_CREDENTIAL_PAIRS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("admin", "12345"),
    ("admin", "12345678"),
    ("admin", "changeme"),
    ("admin", "letmein"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("root", "root"),
    ("root", "toor"),
    ("root", "password"),
    ("test", "test"),
    ("guest", "guest"),
    ("user", "user"),
    ("demo", "demo"),
]


def check_default_credentials(
    login_url: str,
    username_field: str,
    password_field: str,
    logged_in_indicator: Optional[str],
    delay_seconds: float = 1.5,
) -> List[RawFinding]:
    if not logged_in_indicator:
        return []

    findings: List[RawFinding] = []
    session = requests.Session()
    for username, password in DEFAULT_CREDENTIAL_PAIRS:
        try:
            response = session.post(
                login_url,
                data={username_field: username, password_field: password},
                timeout=15,
                allow_redirects=True,
            )
        except requests.RequestException:
            time.sleep(delay_seconds)
            continue

        if logged_in_indicator in response.text:
            findings.append(
                RawFinding(
                    tool="default-creds-check",
                    category=OwaspCategory.A07_AUTH_FAILURES,
                    title=f"Default credentials accepted: {username}/{password}",
                    url=login_url,
                    raw_severity="High",
                    description=(
                        f"The login form at {login_url} accepted the well-known default "
                        f"credential pair '{username}'/'{password}'. Change or disable this account."
                    ),
                    evidence=f"HTTP {response.status_code} on POST to {login_url}; logged-in indicator matched.",
                )
            )
        time.sleep(delay_seconds)
    return findings
