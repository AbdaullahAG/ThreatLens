"""
Lookup — asks the sources about every IOC, within their limits.

A large log can hold hundreds of indicators, while a free VirusTotal key
allows 4 lookups per minute and 500 per day. When there are more indicators
than ``--vt-max``, the other sources are asked about all of them first, and
VirusTotal then only about those where its answer matters most. Every result
that VirusTotal was not asked about says so.
"""

from __future__ import annotations

import argparse
import logging
import time
from typing import Optional

from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskID, TextColumn, TimeElapsedColumn

from src.enrichers.registry import ask_source, enrich_ioc
from src.models import IOC, EnrichmentResult, IOCType
from src.storage import InvestigationStore
from src.utils.quota import RequestBudget
from src.utils.security import sanitize_ioc_for_external

DEFAULT_VT_MAX = 40
LIMITED_SOURCE = "virustotal"
# Changes with the verdict rules and stored fields, so results cached under
# older rules are looked up again instead of repeating a wrong verdict.
_CACHE_VERSION = "v4"


class LookupRunner:
    def __init__(
        self, store: InvestigationStore, args: argparse.Namespace, budget: RequestBudget,
        logger: logging.Logger, console: Console,
    ):
        self.store = store
        self.args = args
        self.budget = budget
        self.logger = logger
        self.console = console
        self.interrupted = False
        self._local_only = getattr(args, "privacy_mode", "standard") == "local-only"

    def run(self, iocs: list[IOC], enrichers: list) -> list[EnrichmentResult]:
        """Return one result per IOC, in order. After Ctrl+C, those already looked up."""
        cached = {self._key(ioc): result for ioc in iocs if (result := self._cached(ioc, enrichers))}
        pending = [ioc for ioc in iocs if self._key(ioc) not in cached]
        postponed = self._postponed_source(pending, enrichers)
        held = self.budget.hold(self.args.vt_max) if postponed else 0
        if not self._local_only:
            self._warn_about_budget(pending, enrichers, postponed)
            self._prefetch(pending, enrichers)

        results: dict[str, EnrichmentResult] = {}
        with self._progress() as progress:
            task = progress.add_task("[cyan]Enriching IOCs...", total=len(iocs))
            try:
                for ioc in iocs:
                    self._describe(progress, task, "Enriching", ioc)
                    result = cached.get(self._key(ioc))
                    if result is None:
                        result = self._look_up(ioc, enrichers, postponed)
                        if not postponed:
                            self._cache(result, enrichers)
                    results[self._key(ioc)] = result
                    progress.advance(task)
            except KeyboardInterrupt:
                self.interrupted = True  # keep what was already looked up
            if postponed:
                self.budget.release(held)
                asked = [results[key] for ioc in pending if (key := self._key(ioc)) in results]
                self._ask_postponed(asked, postponed, progress)
                for result in asked:
                    self._cache(result, enrichers)
        return list(results.values())

    # -- VirusTotal, for the IOCs where it matters most -------------------

    def _postponed_source(self, pending: list[IOC], enrichers: list) -> Optional[object]:
        """The source to ask last and only about some IOCs, if there are too many."""
        limit = self.args.vt_max
        source = next((enricher for enricher in enrichers if enricher.name == LIMITED_SOURCE), None)
        if source is None or not limit or sum(ioc.ioc_type in source.supports for ioc in pending) <= limit:
            return None
        return source

    def _ask_postponed(self, results: list[EnrichmentResult], source, progress: Progress) -> None:
        candidates = sorted((result for result in results if result.ioc.ioc_type in source.supports), key=_usefulness)
        chosen = candidates[:self.args.vt_max] if not self.interrupted else []
        self.console.print(
            f"[dim]VirusTotal is asked about {len(chosen)} of {len(candidates)} indicators, those where its "
            "answer matters most. --vt-max changes the number.[/]"
        )
        asked = 0
        try:
            task = progress.add_task("[cyan]Asking VirusTotal...", total=len(chosen), visible=bool(chosen))
            for result in chosen:
                self._describe(progress, task, "VirusTotal", result.ioc)
                ask_source(source, sanitize_ioc_for_external(result.ioc), result)
                result.set_verdict()
                asked += 1
                progress.advance(task)
        except KeyboardInterrupt:
            self.interrupted = True
        for result in candidates[asked:]:
            result.errors[source.name] = (
                "interrupted" if self.interrupted else f"not asked: over the limit of {self.args.vt_max} (--vt-max)"
            )
            result.failed_sources.append(source.name)
            result.set_verdict()

    # -- One IOC ----------------------------------------------------------

    def _look_up(self, ioc: IOC, enrichers: list, postponed) -> EnrichmentResult:
        if self._local_only:
            result = EnrichmentResult(ioc=ioc)
            result.errors["privacy"] = "No unexpired local result; external lookups are disabled"
            result.set_verdict()
            return result
        return enrich_ioc(
            ioc, enrichers, external_ioc=sanitize_ioc_for_external(ioc),
            allow_private=self.args.allow_private_iocs, stale_after_days=self.args.stale_after,
            postponed=postponed,
        )

    def _prefetch(self, pending: list[IOC], enrichers: list) -> None:
        """Fetch what a source offers in bulk (EPSS) in a few requests, not one per CVE."""
        cves = [ioc.value for ioc in pending if ioc.ioc_type == IOCType.CVE]
        for enricher in enrichers if cves else []:
            if hasattr(enricher, "prefetch"):
                try:
                    enricher.prefetch(cves)
                except Exception as exc:  # noqa: BLE001 - each CVE is still looked up on its own
                    self.logger.warning("[%s] batch lookup failed: %s", enricher.name, type(exc).__name__)

    def _warn_about_budget(self, pending: list[IOC], enrichers: list, postponed) -> None:
        """Say before starting that the request limit is too low, not after."""
        needed = sum(
            enricher.requests_per_lookup for ioc in pending for enricher in enrichers
            if ioc.ioc_type in enricher.supports and enricher is not postponed
        )
        if needed > self.budget.available:
            self.console.print(
                f"[yellow]⚠ About {needed} requests are needed and {self.budget.available} are allowed, so some "
                "IOCs will stay without an answer. Raise --max-requests, or ask fewer sources with --apis.[/]"
            )

    # -- Cache ------------------------------------------------------------

    @staticmethod
    def _key(ioc: IOC) -> str:
        return f"{ioc.ioc_type.value}:{ioc.value}"

    @staticmethod
    def _scope(ioc: IOC, enrichers: list) -> str:
        return f"{_CACHE_VERSION}:" + ",".join(sorted(e.name for e in enrichers if ioc.ioc_type in e.supports))

    def _cached(self, ioc: IOC, enrichers: list) -> Optional[EnrichmentResult]:
        now = int(time.time())
        if self.args.no_cache:
            return None
        if self._local_only:
            result = self.store.get_cached_any_scope(ioc, now)
        elif getattr(self.args, "watchlist_scan", False):
            return None
        else:
            result = self.store.get_cached(ioc, now, self._scope(ioc, enrichers))
        if result:
            result.cached = True
            result.refresh(self.args.stale_after)
            result.explanation.append("Returned from the local cache.")
        return result

    def _cache(self, result: EnrichmentResult, enrichers: list) -> None:
        """Keep a complete answer. One with a source missing is asked again next time."""
        if result.cached or self._local_only or not self.args.cache_ttl or result.failed_sources:
            return
        self.store.cache_result(
            result, int(time.time()) + self.args.cache_ttl, self._scope(result.ioc, enrichers)
        )

    # -- Progress ---------------------------------------------------------

    def _progress(self) -> Progress:
        return Progress(
            SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("({task.completed}/{task.total})"), TimeElapsedColumn(),
            console=self.console, transient=False,
        )

    @staticmethod
    def _describe(progress: Progress, task: TaskID, action: str, ioc: IOC) -> None:
        progress.update(
            task, description=f"[cyan]{action} [bold]{ioc.ioc_type.value}[/]: {escape(ioc.value[:40])}"
        )


def _usefulness(result: EnrichmentResult) -> int:
    """Order IOCs by how much VirusTotal's answer can change, most first."""
    if result.verdict == "Suspicious":
        return 0  # it confirms or relativizes a doubt
    if result.verdict == "Unknown":
        return 1 if result.ioc.ioc_type == IOCType.HASH else 2  # often the only source that knows it
    return 3 if result.verdict == "Malicious" else 4
