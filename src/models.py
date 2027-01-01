"""
IOC Models — typed dataclasses for all Indicator of Compromise types.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Any
from datetime import datetime
from enum import Enum

from src.utils.dates import age_in_days, age_text


# How many affected products reports and terminal tables carry per CVE.
AFFECTED_PRODUCTS_DISPLAY_LIMIT = 20


# Sources whose answer covers an indicator well enough that "nothing found"
# supports a "Clean" verdict. Others can raise an alarm but cannot clear:
# OTX without pulses, a URLScan page without a verdict or Shodan's open ports
# only mean that nobody reported anything there.
CLEARING_SOURCES = frozenset({"abuseipdb", "virustotal"})

# One or two of VirusTotal's ~90 engines are often a false positive, so an IP,
# domain or URL needs this many detections to be "Malicious" on that basis.
MIN_MALICIOUS_ENGINES = 3

# For files, where engines detect content rather than list an address: this
# many detections, or half of the engines that scanned the file.
MIN_MALICIOUS_FILE_ENGINES = 10

_LEVELS = {"Suspicious": 1, "Malicious": 2}

# Evidence older than this many days is reported as outdated (--stale-after).
DEFAULT_STALE_AFTER_DAYS = 90

# What the date of each source's evidence stands for.
EVIDENCE_DATE_LABELS = {
    "virustotal": "VirusTotal last scan",
    "urlscan": "URLScan last scan",
    "abuseipdb": "AbuseIPDB last report",
    "otx": "OTX last pulse update",
    "shodan": "Shodan last scan",
}


SOURCE_NAMES = {
    "abuseipdb": "AbuseIPDB", "virustotal": "VirusTotal", "otx": "OTX", "shodan": "Shodan",
    "urlscan": "URLScan", "nvd": "NVD", "cisa_kev": "CISA KEV", "epss": "EPSS",
    "registry": "no source", "validation": "not looked up", "privacy": "privacy mode",
}


class IOCType(str, Enum):
    IP = "IP"
    DOMAIN = "Domain"
    URL = "URL"
    HASH = "Hash"
    CVE = "CVE"


@dataclass
class IOC:
    """Represents a single Indicator of Compromise."""
    value: str
    ioc_type: IOCType

    def __str__(self):
        return f"[{self.ioc_type.value}] {self.value}"


@dataclass
class AssetRecord:
    """A single row of imported asset inventory data."""
    criticality: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    internet_facing: Optional[bool] = False  # None: not stated in the inventory
    owner: Optional[str] = None
    product: Optional[str] = None
    components: Optional[str] = None  # libraries bundled in the product


@dataclass
class EnrichmentResult:
    """
    Holds aggregated enrichment data for a single IOC
    from one or more threat intelligence APIs.
    """
    ioc: IOC

    # Common fields
    verdict: str = "Unknown"           # Clean / Suspicious / Malicious / Unknown
    confidence_score: int = 0          # 0–100
    country: Optional[str] = None
    isp: Optional[str] = None
    domain: Optional[str] = None

    # IP-specific
    total_reports: int = 0
    last_reported: Optional[str] = None
    abuse_score: int = 0
    usage_type: Optional[str] = None
    hostnames: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    shodan_tags: list[str] = field(default_factory=list)
    shodan_vulns: list[str] = field(default_factory=list)
    organization: Optional[str] = None
    asn: Optional[str] = None

    # Domain/URL-specific
    malicious_votes: int = 0
    harmless_votes: int = 0
    suspicious_votes: int = 0
    categories: list[str] = field(default_factory=list)
    urlscan_screenshot: Optional[str] = None
    urlscan_verdict: Optional[str] = None

    # Hash-specific
    file_name: Optional[str] = None
    file_type: Optional[str] = None
    file_size: Optional[int] = None
    positives: int = 0
    total_scanners: int = 0
    tags: list[str] = field(default_factory=list)

    # CVE-specific
    cve_description: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    attack_vector: Optional[str] = None  # "NETWORK", "ADJACENT_NETWORK", "LOCAL" or "PHYSICAL"
    cvss_source: Optional[str] = None  # who assigned the score, e.g. "NIST"
    severity: Optional[str] = None
    published_date: Optional[str] = None
    affected_products: list[str] = field(default_factory=list)  # display names, capped
    # Every affected product as "vendor:product", used for asset matching.
    affected_cpe_products: list[str] = field(default_factory=list)
    affected_products_truncated: bool = False
    # Affected versions of each of them, as rules such as ">=7.0.0 <7.0.14".
    affected_versions: dict[str, list[str]] = field(default_factory=dict)
    # Software that the affected products are plug-ins of, e.g. "wordpress".
    affected_platforms: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)

    # Vulnerability intelligence (CISA KEV / EPSS)
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    cisa_kev: bool = False
    cisa_kev_due_date: Optional[str] = None
    cisa_kev_ransomware_use: bool = False

    # Per-source raw results (for verbose/JSON output)
    sources: dict[str, Any] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    # Sources that could not be asked or did not answer. A source that
    # answered "not found" is in ``errors`` only.
    failed_sources: list[str] = field(default_factory=list)
    explanation: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # kept when the verdict is derived again
    cached: bool = False
    looked_up_at: str = ""  # UTC time at which the sources were asked

    # When each source's evidence was collected or reported (UTC). This is not
    # when ThreatLens asked: a fresh lookup can return an old scan.
    evidence_dates: dict[str, str] = field(default_factory=dict)
    stale_after_days: int = DEFAULT_STALE_AFTER_DAYS

    def _signals(self, without: frozenset[str] = frozenset()) -> list[tuple[str, int, str]]:
        """What raises suspicion, as (source, level, reason), strongest first.

        Level 2 is enough for "Malicious", level 1 for "Suspicious". Several
        weak signals do not add up to a strong one.
        """
        signals: list[tuple[str, int, str]] = []
        is_hash = self.ioc.ioc_type == IOCType.HASH
        if self.abuse_score >= 25:
            signals.append((
                "abuseipdb", 2 if self.abuse_score >= 75 else 1,
                f"AbuseIPDB confidence score is {self.abuse_score}%",
            ))

        engines = self.virustotal_votes("malicious") or 0
        doubtful = self.virustotal_votes("suspicious") or 0
        if is_hash and self.positives:
            # A few engines are often wrong about a file; ten, or half of a
            # smaller number, are not.
            strong = self.positives >= MIN_MALICIOUS_FILE_ENGINES or (
                self.total_scanners and self.positives / self.total_scanners >= 0.5
            )
            signals.append((
                "virustotal", 2 if strong else 1, f"{self.positives}/{self.total_scanners} scanners detected the file"
            ))
        elif not is_hash and engines >= MIN_MALICIOUS_ENGINES:
            signals.append(("virustotal", 2, f"{engines} VirusTotal engine(s) flag it as malicious"))
        elif not is_hash and engines:
            signals.append((
                "virustotal", 1,
                f"Only {engines} VirusTotal engine(s) flag it as malicious "
                f"({MIN_MALICIOUS_ENGINES} are needed for Malicious)",
            ))
        elif doubtful:
            signals.append(("virustotal", 1, f"{doubtful} VirusTotal engine(s) flag it as suspicious"))

        otx, urlscan = self.sources.get("otx"), self.sources.get("urlscan")
        listed = isinstance(otx, dict) and otx.get("pulse_count") and not otx.get("allow_listed")
        if listed:
            signals.append(("otx", 1, f"OTX links it to {otx['pulse_count']} threat report(s) (pulses)"))
        scan = urlscan.get("verdict") if isinstance(urlscan, dict) else None
        if scan == "Malicious" and not urlscan.get("subpage_only"):
            signals.append(("urlscan", 2, "URLScan found it malicious"))
        elif scan == "Malicious":
            signals.append(("urlscan", 1, "URLScan found one page of this host malicious, not its front page"))
        elif scan == "Suspicious":
            signals.append(("urlscan", 1, "URLScan found it suspicious"))

        # Votes that none of the sources above explains.
        if self.malicious_votes > max(engines, self.positives, scan == "Malicious"):
            signals.append(("other", 1 if is_hash else 2, f"{self.malicious_votes} malicious source signal(s)"))
        if self.suspicious_votes > max(doubtful, bool(listed), scan in {"Malicious", "Suspicious"}):
            signals.append(("other", 1, f"{self.suspicious_votes} suspicious source signal(s)"))
        return sorted((item for item in signals if item[0] not in without), key=lambda item: -item[1])

    def set_verdict(self):
        """Derive a verdict only when at least one compatible provider succeeded."""
        self.explanation = []
        if not self.sources:
            self.verdict = "Unknown"
            self.confidence_score = 0
            self.explanation.append("No enrichment source returned usable evidence.")
        elif self.ioc.ioc_type == IOCType.CVE:
            self._set_severity()
        else:
            signals = self._signals()
            level = signals[0][1] if signals else 0
            self.verdict = {0: "Clean", 1: "Suspicious", 2: "Malicious"}[level]
            if signals:
                self.explanation.append("; ".join(reason for _source, _level, reason in signals) + ".")
            elif not CLEARING_SOURCES & self.sources.keys():
                self.verdict = "Unknown"
                no_record = "virustotal" in self.errors and "virustotal" not in self.failed_sources
                self.explanation.append(
                    "Nothing was reported, but that does not clear it: "
                    + ("VirusTotal has no scan of it." if no_record else
                       "neither AbuseIPDB nor VirusTotal gave an answer.")
                )
            else:
                self.explanation.append("The sources that answered reported nothing against it.")
            if 0 < self.abuse_score < 25:
                self.explanation.append(
                    f"AbuseIPDB has {self.total_reports} report(s) with a confidence score of {self.abuse_score}%, "
                    "below the 25% that counts as suspicious here."
                )

        self._set_confidence()
        engines = self.flagging_engines()
        if engines:
            self.explanation.append(f"Flagged on VirusTotal by: {', '.join(engines)}.")
        self.explanation += self.evidence_notes()
        unanswered = self.unanswered_text()
        if unanswered:
            self.explanation.append(unanswered)
        self.explanation += self.notes

    def _set_severity(self) -> None:
        """A CVE's verdict is its CVSS severity."""
        score = self.cvss_score
        if score is not None:
            self.verdict = (
                "Critical" if score >= 9.0 else "High" if score >= 7.0 else "Medium" if score >= 4.0 else "Low"
            )
            self.explanation.append(
                f"{self.cvss_version or 'CVSS'} score {score}"
                + (f" from {self.cvss_source}" if self.cvss_source else "") + "."
            )
        else:
            self.verdict = "Unknown"
            if "nvd" in self.sources:
                self.explanation.append("NVD has published no CVSS score for this CVE yet.")
            elif "nvd" in self.errors and "nvd" not in self.failed_sources:
                self.explanation.append(f"{self.errors['nvd']}.")
            else:
                self.explanation.append("The severity is unknown because NVD was not asked or did not answer.")
        if self.cisa_kev:
            self.explanation.append(
                "Listed in the CISA KEV catalog: it is exploited in real attacks"
                + (", including ransomware campaigns." if self.cisa_kev_ransomware_use else ".")
            )

    def _set_confidence(self) -> None:
        """Score how well the verdict is supported.

        Only sources that support the verdict count, and each one whose
        evidence is outdated always lowers the score.
        """
        if self.verdict == "Unknown":
            self.confidence_score = 0
            return
        if self.ioc.ioc_type == IOCType.CVE:
            supporting = set(self.sources)
        elif self.verdict == "Clean":
            supporting = self.sources.keys() & {"abuseipdb", "virustotal", "otx", "urlscan"}
        else:
            supporting = {source for source, _level, _reason in self._signals()}
        outdated = supporting & set(self.outdated_sources())
        source_factor = max(0, min(45, len(supporting) * 20) - len(outdated) * 20)
        signal_factor = {"Malicious": 45, "Critical": 45, "Suspicious": 30, "High": 30}.get(self.verdict, 20)
        self.confidence_score = min(100, source_factor + signal_factor)
        self.explanation.append(
            f"Confidence {self.confidence_score}/100: {len(supporting)} of {len(self.sources)} "
            "answering source(s) support this verdict"
            + (f", {len(outdated)} of them with outdated evidence." if outdated else ".")
        )

    def refresh(self, stale_after_days: int) -> None:
        """Re-evaluate a stored result, whose evidence has aged since."""
        self.stale_after_days = stale_after_days
        if self.sources:
            self.set_verdict()

    def unanswered_text(self) -> Optional[str]:
        """Which sources did not answer and why, or None."""
        failed = [name for name in self.failed_sources if name in self.errors]
        if not failed:
            return None
        return "Not answered: " + "; ".join(
            f"{SOURCE_NAMES.get(name, name)} ({self.errors[name]})" for name in failed
        ) + "."

    def summary_group(self) -> str:
        """Group for summary counts. A CVE known to be exploited is never low."""
        if self.verdict in {"Malicious", "Critical"} or self.cisa_kev:
            return "malicious"
        if self.verdict in {"Suspicious", "High", "Medium"}:
            return "suspicious"
        return "clean" if self.verdict in {"Clean", "Low"} else "unknown"

    def abuseipdb_value(self, name: str) -> Optional[int]:
        """A number from AbuseIPDB, or None if it did not answer: that is not a zero."""
        return getattr(self, name) if "abuseipdb" in self.sources else None

    def _signal_sources(self) -> set[str]:
        """Sources whose own answer raises suspicion."""
        return {source for source, _level, _reason in self._signals()} & self.sources.keys()

    def outdated_sources(self, now: Optional[datetime] = None) -> list[str]:
        """Sources whose evidence is older than ``stale_after_days``.

        The date of an AbuseIPDB report or OTX pulse matters only when it
        raises suspicion: no recent reports is a current, reassuring answer.
        Detections of a file do not expire, because its content cannot change.
        """
        signals = self._signal_sources()
        outdated = []
        for source, date in self.evidence_dates.items():
            age = age_in_days(date, now)
            if source not in self.sources or age is None or age <= self.stale_after_days:
                continue
            if source in {"abuseipdb", "otx"} and source not in signals:
                continue
            if self.ioc.ioc_type == IOCType.HASH and source in signals:
                continue
            outdated.append(source)
        return sorted(outdated)

    def freshness_note(self, now: Optional[datetime] = None) -> Optional[str]:
        """Warn about outdated evidence, or None when nothing is outdated."""
        outdated = self.outdated_sources(now)
        if not outdated:
            return None
        listed = "; ".join(
            f"{EVIDENCE_DATE_LABELS.get(source, source)} {self.evidence_dates[source][:10]} "
            f"({age_text(age_in_days(self.evidence_dates[source], now) or 0)})"
            for source in outdated
        )
        note = f"Outdated evidence: {listed}."
        if self.verdict == "Clean" and CLEARING_SOURCES & self.sources.keys() <= set(outdated):
            reason = (
                "engines may detect the file now" if self.ioc.ioc_type == IOCType.HASH
                else "it may have become malicious since"
            )
            note += f" Nothing newer supports this verdict; {reason}."
        elif self.verdict in _LEVELS:
            current = self._signals(frozenset(outdated))
            level = current[0][1] if current else 0
            if level == 0:
                note += (
                    " Nothing newer supports this verdict; the indicator may have been cleaned up "
                    "or reassigned since."
                )
            elif level < _LEVELS[self.verdict]:
                note += " Newer evidence supports only Suspicious."
        return note

    def virustotal_votes(self, kind: str) -> int | None:
        """VirusTotal's own count for a vote kind, or None if it did not answer."""
        counts = self.sources.get("virustotal")
        return counts.get(kind) if isinstance(counts, dict) else None

    def virustotal_only(self, now: Optional[datetime] = None) -> bool:
        """Whether VirusTotal alone currently supports a suspicious or malicious verdict.

        Not asked for files: their content cannot change, so a detection
        cannot be left over from an earlier owner or use.
        """
        if self.verdict not in _LEVELS or self.ioc.ioc_type == IOCType.HASH:
            return False
        current = self._signals(frozenset(self.outdated_sources(now)))
        return [source for source, _level, _reason in current] == ["virustotal"] and (
            current[0][1] >= _LEVELS[self.verdict]
        )

    def virustotal_only_note(self, now: Optional[datetime] = None) -> Optional[str]:
        """Warn that no other source backs the verdict, or None."""
        if not self.virustotal_only(now):
            return None
        others = [SOURCE_NAMES[name] for name in ("abuseipdb", "otx", "urlscan") if name in self.sources]
        reason = (
            f"no recent supporting signal from {', '.join(others)}" if others
            else "no other reputation source answered"
        )
        return (
            f"Only VirusTotal supports this verdict: {reason}. VirusTotal does not date each engine's "
            "entry, so some may be old; check the engines that flagged it."
        )

    def allow_listed_note(self) -> Optional[str]:
        """Point out a likely false positive, without changing the verdict."""
        listed_by = [
            SOURCE_NAMES[name] for name in ("abuseipdb", "otx")
            if isinstance(self.sources.get(name), dict) and self.sources[name].get("allow_listed")
        ]
        if not listed_by or self.verdict not in _LEVELS:
            return None
        return f"{' and '.join(listed_by)} list(s) it as known good, so this may be a false positive."

    def evidence_notes(self, now: Optional[datetime] = None) -> list[str]:
        """Warnings about how current and how well supported the evidence is."""
        undated = (
            "VirusTotal gave no scan date, so the age of its answer is unknown."
            if "virustotal" in self.sources and "virustotal" not in self.evidence_dates else None
        )
        notes = (self.freshness_note(now), undated, self.virustotal_only_note(now), self.allow_listed_note())
        return [note for note in notes if note]

    def flagging_engines(self) -> list[str]:
        """VirusTotal engines that flagged the IOC, with their label when it adds something."""
        virustotal = self.sources.get("virustotal")
        flagged = virustotal.get("flagged_by") if isinstance(virustotal, dict) else None
        engines = []
        for item in flagged if isinstance(flagged, list) else []:
            if not isinstance(item, dict) or not item.get("engine"):
                continue
            label = item.get("result") or item.get("category")
            engines.append(item["engine"] if label in (None, "malicious") else f"{item['engine']} ({label})")
        return engines

    def unnamed_engines(self) -> int:
        """How many flagging engines VirusTotal counted but did not name readably."""
        votes = (self.virustotal_votes("malicious") or 0) + (self.virustotal_votes("suspicious") or 0)
        return max(0, votes - len(self.flagging_engines()))

    def to_dict(self) -> dict[str, Any]:
        data = dict(self.__dict__)
        data["ioc"] = {"value": self.ioc.value, "type": self.ioc.ioc_type.value}
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EnrichmentResult":
        ioc_data = data["ioc"]
        known = {field_name for field_name in cls.__dataclass_fields__ if field_name != "ioc"}
        values = {key: value for key, value in data.items() if key in known}
        return cls(ioc=IOC(ioc_data["value"], IOCType(ioc_data["type"])), **values)
