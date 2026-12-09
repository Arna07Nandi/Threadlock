"""
Threadlock v1.1+ — Zero-Dependency Supabase PostgREST Persistence Layer
=======================================================================
Mirrors waitlist signups, OAuth connection metadata, and anonymized
agreement-drift counts to Supabase Postgres over HTTPS when configured
(`SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY`).

Supports BOTH legacy `service_role` JWT keys (`eyJhbG...`) and new
Supabase `sb_secret_...` keys, auto-strips trailing `/rest/v1`, and
falls back cleanly to local SQLite when unset or unreachable.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional


class SupabaseStore:
    def __init__(
        self,
        url: Optional[str] = None,
        service_role_key: Optional[str] = None,
        timeout_sec: float = 5.0,
        transport: Optional[Callable[[urllib.request.Request, float], int]] = None,
    ) -> None:
        raw_url = (url if url is not None else os.environ.get("SUPABASE_URL", "")).strip().rstrip("/")
        if raw_url.endswith("/rest/v1"):
            raw_url = raw_url[:-8].rstrip("/")
        self.url = raw_url
        self.service_role_key = (
            service_role_key
            if service_role_key is not None
            else os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
        ).strip()
        self.timeout_sec = timeout_sec
        self._transport = transport
        self.last_error: str = ""

    @property
    def is_enabled(self) -> bool:
        return bool(self.url.startswith("https://") and len(self.service_role_key) >= 16)

    def _post_rest(
        self,
        table: str,
        payload: Dict[str, Any],
        on_conflict: Optional[str] = None,
    ) -> bool:
        if not self.is_enabled:
            return False

        endpoint = f"{self.url}/rest/v1/{table}"
        if on_conflict:
            endpoint += f"?on_conflict={on_conflict}"

        body = json.dumps(payload).encode("utf-8")
        headers = {
            "apikey": self.service_role_key,
            "Content-Type": "application/json",
            "Prefer": "resolution=merge-duplicates,return=minimal",
        }
        # Only send Authorization: Bearer for JWT keys (eyJ...); new sb_secret_ keys use apikey only
        if self.service_role_key.startswith("eyJ"):
            headers["Authorization"] = f"Bearer {self.service_role_key}"

        req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")

        try:
            if self._transport is not None:
                status = self._transport(req, self.timeout_sec)
                self.last_error = ""
                return 200 <= int(status) < 300
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                self.last_error = ""
                return 200 <= int(resp.status) < 300
        except urllib.error.HTTPError as e:
            self.last_error = f"HTTP {e.code}"
            return False
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            self.last_error = type(e).__name__
            return False

    def upsert_waitlist(
        self,
        email: str,
        platform: str = "macOS",
        created_at: Optional[str] = None,
    ) -> bool:
        ts = created_at or datetime.now(timezone.utc).isoformat()
        return self._post_rest(
            "threadlock_waitlist",
            {
                "email": email.strip().lower(),
                "platform": platform,
                "created_at": ts,
            },
            on_conflict="email",
        )

    def log_agreement_diff_event(
        self,
        prior_agreed: str,
        incoming_contract: str,
        drift_count: int,
        fields: List[str],
        created_at: Optional[str] = None,
    ) -> bool:
        """
        Privacy-preserving telemetry: stores only a SHA-256 fingerprint and
        which dimensions drifted—never raw client contract text.
        """
        fingerprint = hashlib.sha256(
            f"{prior_agreed}\n---\n{incoming_contract}".encode("utf-8")
        ).hexdigest()[:32]
        ts = created_at or datetime.now(timezone.utc).isoformat()
        return self._post_rest(
            "threadlock_agreement_diffs",
            {
                "fingerprint": fingerprint,
                "drift_count": int(drift_count),
                "drifted_fields": fields,
                "created_at": ts,
            },
        )

    def upsert_oauth_connection(
        self,
        user_id: str,
        provider: str,
        status: str = "connected",
        scopes: Optional[List[str]] = None,
        updated_at: Optional[str] = None,
    ) -> bool:
        ts = updated_at or datetime.now(timezone.utc).isoformat()
        return self._post_rest(
            "threadlock_oauth_connections",
            {
                "user_id": user_id,
                "provider": provider,
                "status": status,
                "scopes": scopes or [],
                "updated_at": ts,
            },
            on_conflict="user_id,provider",
        )
