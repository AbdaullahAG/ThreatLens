"""Shared safe HTTP client for intelligence providers."""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections import deque
from typing import Optional, TYPE_CHECKING

import requests

from src import __version__
from src.models import EnrichmentResult, IOC
from src.utils.quota import RequestBudget
from src.utils.security import bounded_json_response, redact_secrets, validate_https_endpoint

# After a limit that did not clear, how long to leave a provider alone.
_BLOCKED_SECONDS = 60

if TYPE_CHECKING:
    from src.storage import InvestigationStore


class BaseEnricher(ABC):
    name: str = "base"
    supports: list = []
    allowed_hosts: set[str] = set()
    requests_per_lookup = 1
    # Answers that mean "too many requests", and how long to wait before each
    # retry when the provider does not say (Retry-After).
    rate_limit_statuses: frozenset[int] = frozenset({429})
    rate_limit_waits: tuple[int, ...] = (5, 15)
    # A published limit to respect up front, as (requests, seconds).
    rate_limit: Optional[tuple[int, float]] = None
    # A limit that only some keys have. It is respected once the source reports it.
    possible_rate_limit: Optional[tuple[int, float]] = None

    def __init__(
        self,
        api_key: Optional[str],
        timeout: int = 10,
        delay: float = 0.5,
        request_budget: Optional[RequestBudget] = None,
        store: Optional["InvestigationStore"] = None,
    ):
        self.api_key = api_key
        self.timeout = timeout
        self.delay = delay
        self.request_budget = request_budget
        # Optional handle to the local SQLite store, used by enrichers that
        # cache bulk feeds (e.g. CISA KEV) rather than per-IOC lookups.
        self.store = store
        self._failure: Optional[tuple[str, bool]] = None
        self._blocked_until = 0.0
        self._sent_at: deque[float] = deque()
        self.logger = logging.getLogger(f"threatlens.{self.name}")
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": f"ThreatLens/{__version__}"})

    def is_available(self) -> bool:
        return True

    @abstractmethod
    def enrich(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        """Enrich ``result`` without propagating provider errors."""

    def fail(self, result: EnrichmentResult, message: str = "No data", *, answered: bool = False) -> EnrichmentResult:
        """Record why this provider contributes nothing to ``result``.

        ``answered`` means the provider replied and has no such entry. Every
        other failure is temporary or fixable, so the result is not cached and
        the provider is listed as not having answered.
        """
        if not answered and self._failure:
            message, answered = self._failure
        result.errors[self.name] = message
        if not answered and self.name not in result.failed_sources:
            result.failed_sources.append(self.name)
        return result

    def get(
        self,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        only: frozenset[str] | None = None,
    ) -> Optional[dict]:
        """GET only an approved HTTPS host with bounded retries and budget.

        Returns None on failure; ``fail()`` then records the reason.
        """
        self._failure = None
        if not validate_https_endpoint(url, self.allowed_hosts):
            self.logger.error("[%s] blocked unexpected provider endpoint", self.name)
            return self._failed("request blocked: unexpected address")
        if time.monotonic() < self._blocked_until:
            return self._failed("rate limited")
        try:
            response = self._request(url, params, headers)
            if response is None:
                return None
            status = response.status_code
            if status == 200:
                return self._json_payload(response, only)
            response.close()
            if status == 404:
                self.logger.debug("[%s] IOC not found", self.name)
                return self._failed("Not found", answered=True)
            if status in self.rate_limit_statuses:
                # The limit did not clear, so it is probably a daily quota.
                self._blocked_until = time.monotonic() + _BLOCKED_SECONDS
                self.logger.warning("[%s] still rate limited; not asking it for the next minute", self.name)
                return self._failed("rate limited")
            if status == 401:
                self.logger.error("[%s] API key rejected", self.name)
                return self._failed("API key rejected")
            self.logger.warning("[%s] provider returned HTTP %s", self.name, status)
            return self._failed("access denied (HTTP 403)" if status == 403 else f"provider error (HTTP {status})")
        except requests.exceptions.Timeout:
            self.logger.warning("[%s] request timed out", self.name)
            return self._failed("timed out")
        except requests.RequestException as exc:
            self.logger.warning("[%s] request failed: %s", self.name, redact_secrets(exc, self.api_key))
            return self._failed("connection failed")
        except ValueError:
            self.logger.warning("[%s] invalid or oversized JSON response", self.name)
            return self._failed("unreadable answer")
        finally:
            if self.delay:
                time.sleep(self.delay)

    def _failed(self, reason: str, *, answered: bool = False) -> None:
        self._failure = (reason, answered)
        return None

    def _request(
        self, url: str, params: dict[str, str] | None, headers: dict[str, str] | None
    ) -> Optional[requests.Response]:
        """Send with bounded retries for limits, brief outages and dropped connections."""
        dropped = 0
        limited = 0
        while True:
            if self.request_budget and not self.request_budget.acquire(self.name):
                self.logger.warning("[%s] request budget exhausted", self.name)
                return self._failed("request budget used up (--max-requests)")
            self._wait_for_slot()
            try:
                response = self._send(url, params, headers)
            except requests.exceptions.ConnectionError as exc:
                # A dropped connection is usually momentary. Timeouts and TLS
                # failures are not retried.
                if dropped or isinstance(exc, (requests.exceptions.Timeout, requests.exceptions.SSLError)):
                    raise
                dropped += 1
                self.logger.debug("[%s] connection dropped; retrying once", self.name)
                time.sleep(1)
                continue
            if response.status_code in {502, 503, 504} and not dropped:
                dropped += 1
                response.close()
                time.sleep(2)
                continue
            if response.status_code in self.rate_limit_statuses and limited < len(self.rate_limit_waits):
                seconds = self._limit_wait(response, limited)
                self.rate_limit = self.rate_limit or self.possible_rate_limit
                limited += 1
                response.close()
                self.logger.warning("[%s] rate limited; waiting %ss", self.name, seconds)
                time.sleep(seconds)
                continue
            return response

    def _limit_wait(self, response: requests.Response, attempt: int) -> int:
        try:
            return min(max(int(response.headers.get("Retry-After", "")), 1), 60)
        except ValueError:
            return self.rate_limit_waits[attempt]

    def _wait_for_slot(self) -> None:
        """Stay within a published limit instead of running into it."""
        if self.rate_limit is None:
            return
        count, seconds = self.rate_limit
        now = time.monotonic()
        while self._sent_at and now - self._sent_at[0] >= seconds:
            self._sent_at.popleft()
        if len(self._sent_at) >= count:
            wait = seconds - (now - self._sent_at[0])
            self.logger.info("[%s] waiting %.0fs to stay within its request limit", self.name, wait)
            time.sleep(wait)
            self._sent_at.popleft()
        self._sent_at.append(time.monotonic())

    def _send(
        self, url: str, params: dict[str, str] | None, headers: dict[str, str] | None
    ) -> requests.Response:
        return self.session.get(
            url, params=params, headers=headers, timeout=self.timeout,
            allow_redirects=False, verify=True, stream=True,
        )

    def _json_payload(
        self, response: requests.Response, only: frozenset[str] | None = None
    ) -> Optional[dict]:
        if "json" not in response.headers.get("Content-Type", "").lower():
            self.logger.warning("[%s] provider returned a non-JSON response", self.name)
            response.close()
            return self._failed("unreadable answer")
        payload = bounded_json_response(response, only=only)
        if payload is None:
            self.logger.warning("[%s] provider response failed size or structure validation", self.name)
            return self._failed("unreadable answer")
        return payload
