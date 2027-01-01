"""
CVE Decision Card — deterministic, explainable triage recommendation.

Given a CVE's enrichment data (NVD CVSS, CISA KEV status, EPSS score) and,
optionally, correlated asset context (which assets run an affected version,
internet-facing exposure, business criticality), produce one of five
recommendations:

    Patch          — remediate on the normal patch cycle / urgently
    Isolate        — reduce exposure now (network-isolate / take offline)
                      while remediation is arranged
    Monitor        — no immediate action; watch for new signals
    Not affected   — no known matching asset in the current inventory
    Undetermined   — a source needed for the answer did not reply; ask again

This is intentionally a deterministic rule table, not a model or score —
every decision returns a human-readable ``reasons`` list explaining exactly
which inputs drove it, so an analyst can audit and challenge it.

Each card also has a ``priority``, to sort a list of CVEs by, and
``next_steps`` naming the assets to act on, in order:

    Critical       — "Isolate", or a severe CVE (KEV, CVSS >= 9 or EPSS >= 50%)
                      with an affected version on a business-critical asset
    High           — any other "Patch" that is in KEV or has an affected asset
    Medium         — any other "Patch"
    Low            — "Monitor"
    None           — "Not affected"
    Unknown        — "Undetermined"

Design notes / limitations
---------------------------
* "Not affected" is only ever returned when every inventory asset could be
  compared with the CVE's complete list of affected products and none of
  them matched, even loosely. Anything less — no inventory, assets without
  product data, an incomplete product list, a possible match, a commonly
  bundled component on assets that do not list their components, or another
  product of an affected vendor or family — leaves exposure "possible"
  or "unknown". Those states never escalate or downgrade the decision, and
  the card says what is missing.
* "Isolate" interrupts a service, so it needs facts and not guesses: an
  asset whose version is known to be affected, that is internet-facing, and a
  vulnerability that can be attacked over the network. A product match
  without a comparable version gives "Patch" and names the hosts to check.
  A business-critical asset that is not internet-facing is not isolated
  either: it is to be patched first, with access to it limited until then.
* CISA KEV listing is treated as a hard floor: a KEV-listed CVE is never
  downgraded to "Monitor" by this function, matching the requirement that
  known-exploited vulnerabilities always receive at least a "Patch"
  recommendation.
* Asset matching itself (see ``src/decision/asset_correlation.py``) compares
  free text and can both miss real matches and produce false positives;
  "Not affected" should be read as "nothing in this inventory matches", not
  as an absolute guarantee.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from src.models import EnrichmentResult, IOCType


class Decision(str, Enum):
    PATCH = "Patch"
    ISOLATE = "Isolate"
    MONITOR = "Monitor"
    NOT_AFFECTED = "Not affected"
    UNDETERMINED = "Undetermined"


class Priority(str, Enum):
    """How soon to act, most urgent first."""
    CRITICAL = "Critical"
    HIGH = "High"
    UNKNOWN = "Unknown"
    MEDIUM = "Medium"
    LOW = "Low"
    NONE = "None"

    @property
    def rank(self) -> int:
        return list(Priority).index(self)


@dataclass
class AssetContext:
    """
    Asset-correlation context for a single CVE, produced by
    ``src.decision.asset_correlation``.
    """
    # Whether NVD returned affected-product data *and* an asset inventory was
    # available to compare with it. Without both, nothing below says anything.
    has_product_data: bool = False
    # Assets that run an affected version of an affected product.
    affected_assets: list[dict] = field(default_factory=list)
    # Assets that run an affected product whose version could not be compared.
    unverified_assets: list[dict] = field(default_factory=list)
    # Assets that run an affected product in a version that is not affected.
    ruled_out_assets: list[dict] = field(default_factory=list)
    # Assets whose product text is too vague to confirm or rule out a match.
    possible_assets: list[dict] = field(default_factory=list)
    # Assets running a differently named product of an affected vendor or family.
    related_assets: list[dict] = field(default_factory=list)
    # Assets that could not be compared because they have no product data.
    unidentified_assets: int = 0
    # False when NVD's affected-product list was cut short.
    product_list_complete: bool = True
    # True when an inventory exists but no affected-product data was returned.
    inventory_unchecked: bool = False
    # True when the CVE is about software commonly shipped inside other products.
    bundled_component: bool = False
    # Assets not confirmed as affected whose bundled components are not listed.
    components_unknown: int = 0
    # Inventory rows that could not be imported, so nothing is known about them.
    unread_rows: int = 0

    @property
    def matched_assets(self) -> list[dict]:
        """Assets that run an affected product, whatever is known about its version."""
        return self.affected_assets + self.unverified_assets

    @property
    def exposure(self) -> str:
        """Summarize the correlation as confirmed, possible, unknown or none."""
        if self.affected_assets:
            return "confirmed"
        if self.unverified_assets or self.possible_assets:
            return "possible"
        if (
            not self.has_product_data or self.related_assets
            or self.unidentified_assets or self.unread_rows or not self.product_list_complete
            or (self.bundled_component and self.components_unknown)
        ):
            return "unknown"
        return "none"

    def exposure_note(self) -> Optional[str]:
        """Explain what an analyst still has to check, or None if nothing is open."""
        if not self.has_product_data:
            return (
                "No affected-product data was returned, so the inventory could not be checked."
                if self.inventory_unchecked else None
            )
        notes = []
        if self.unverified_assets:
            notes.append(
                "Runs the affected product, check whether its version is affected: "
                f"{_asset_names(self.unverified_assets, with_version=True)}."
            )
        if self.possible_assets:
            notes.append(f"Possible match, verify the installed product on: {_asset_names(self.possible_assets)}.")
        if self.related_assets:
            notes.append(
                "Related product (same vendor or family) under a different name, confirm it is not affected on: "
                f"{_asset_names(self.related_assets)}."
            )
        if self.unidentified_assets:
            notes.append(f"Not checked: {self.unidentified_assets} inventory asset(s) have no usable product data.")
        if self.unread_rows:
            notes.append(f"Not checked: {self.unread_rows} row(s) of the inventory file could not be imported.")
        unstated = [asset for asset in self.matched_assets if asset.get("internet_facing", False) is None]
        if unstated:
            notes.append(f"The inventory does not say whether these are internet-facing: {_asset_names(unstated)}.")
        if self.bundled_component and self.components_unknown:
            notes.append(
                "This software is often bundled inside other products, and "
                f"{self.components_unknown} inventory asset(s) do not list their components."
            )
        if not self.product_list_complete:
            notes.append("The list of affected products is incomplete.")
        return " ".join(notes) or None


def _asset_names(assets: list[dict], limit: int = 3, with_version: bool = False) -> str:
    names = [
        str(asset.get("hostname") or asset.get("ip_address") or "unnamed asset")
        + (f" ({_version_text(asset)})" if with_version else "")
        for asset in assets
    ]
    extra = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + extra


def _version_text(asset: dict) -> str:
    listed = asset.get("affected_versions")
    return f"{asset.get('version') or 'no version given'}" + (f"; NVD lists {listed}" if listed else "")


def _is_critical(asset: dict) -> bool:
    return asset.get("criticality") in {"critical", "high"}


def _is_severe(result: EnrichmentResult) -> bool:
    """Exploited, or severe or likely enough to be treated the same on a critical asset."""
    return result.cisa_kev or (result.cvss_score or 0.0) >= 9.0 or (result.epss_score or 0.0) >= 0.5


def _can_be_attacked_remotely(result: EnrichmentResult) -> bool:
    """Whether cutting an asset off from the internet would stop an attack."""
    return result.attack_vector in {None, "NETWORK"}


@dataclass
class CVEDecisionCard:
    cve_id: str
    decision: Decision
    reasons: list[str]
    exposure: str = "unknown"  # "confirmed" | "possible" | "unknown" | "none"
    exposure_note: Optional[str] = None
    assets: list[dict] = field(default_factory=list)  # each with its "match" level
    priority: Priority = Priority.UNKNOWN
    next_steps: list[str] = field(default_factory=list)  # in the order to do them

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "decision": self.decision.value,
            "priority": self.priority.value,
            "next_steps": list(self.next_steps),
            "reasons": list(self.reasons),
            "exposure": self.exposure,
            "assets": [dict(asset) for asset in self.assets],
        }

_ASSET_FIELDS = (
    "hostname", "ip_address", "criticality", "internet_facing", "owner", "product", "components",
    "version", "affected_versions",
)
MAX_CARD_ASSETS = 200  # per match level


def _card_assets(ctx: AssetContext) -> list[dict]:
    """The assets behind a decision, without database and file details."""
    groups = (
        ("confirmed", ctx.affected_assets), ("possible", ctx.unverified_assets + ctx.possible_assets),
        ("related", ctx.related_assets), ("ruled out", ctx.ruled_out_assets),
    )
    assets = []
    for level, group in groups:
        for asset in group[:MAX_CARD_ASSETS]:
            facing = asset.get("internet_facing")
            assets.append({
                "match": level, **{key: asset.get(key) for key in _ASSET_FIELDS},
                "internet_facing": None if facing is None else bool(facing),
            })
    return assets


def _kev_checked(result: EnrichmentResult) -> bool:
    return result.cisa_kev or "cisa_kev" in result.sources


def decide(result: EnrichmentResult, asset_context: Optional[AssetContext] = None) -> CVEDecisionCard:
    """Produce a deterministic Patch/Isolate/Monitor/Not affected decision."""
    if result.ioc.ioc_type != IOCType.CVE:
        raise ValueError("CVE decision cards can only be produced for CVE enrichment results")

    ctx = asset_context or AssetContext()
    decision, reasons = _decide(result, ctx)
    note = ctx.exposure_note()
    if note:
        reasons.append(note)
    return CVEDecisionCard(
        cve_id=result.ioc.value, decision=decision, reasons=reasons,
        exposure=ctx.exposure, exposure_note=note, assets=_card_assets(ctx),
        priority=_priority(result, ctx, decision), next_steps=_next_steps(result, ctx, decision),
    )


def _worth_isolating(result: EnrichmentResult, assets: list[dict]) -> list[dict]:
    """The assets this CVE would justify isolating, if they are internet-facing and affected."""
    if not _is_severe(result) or not _can_be_attacked_remotely(result):
        return []
    return [asset for asset in assets if result.cisa_kev or _is_critical(asset)]


def _to_isolate(result: EnrichmentResult, ctx: AssetContext) -> list[dict]:
    return [asset for asset in _worth_isolating(result, ctx.affected_assets) if asset.get("internet_facing")]


def _isolation_reasons(result: EnrichmentResult, ctx: AssetContext) -> list[str]:
    exposed = _to_isolate(result, ctx)
    if exposed:
        return [f"Internet-facing with an affected version: {_asset_names(exposed, 10)}."]
    if ctx.matched_assets and not _can_be_attacked_remotely(result):
        return ["It cannot be attacked over the internet, so isolating an asset is not the answer."]
    return []


def _priority(result: EnrichmentResult, ctx: AssetContext, decision: Decision) -> Priority:
    if decision is Decision.PATCH:
        if _is_severe(result) and any(map(_is_critical, ctx.affected_assets)):
            return Priority.CRITICAL
        return Priority.HIGH if result.cisa_kev or ctx.affected_assets else Priority.MEDIUM
    return {
        Decision.ISOLATE: Priority.CRITICAL,
        Decision.MONITOR: Priority.LOW,
        Decision.NOT_AFFECTED: Priority.NONE,
    }.get(decision, Priority.UNKNOWN)


def _next_steps(result: EnrichmentResult, ctx: AssetContext, decision: Decision) -> list[str]:
    """What to do on which asset, most urgent first."""
    if decision not in {Decision.ISOLATE, Decision.PATCH}:
        return []
    steps = []
    isolate = _to_isolate(result, ctx)
    if isolate:
        steps.append(f"Isolate until patched: {_asset_names(isolate, 10)}.")

    undecided = [a for a in _worth_isolating(result, ctx.affected_assets) if a.get("internet_facing") is None]
    if undecided:
        steps.append(f"Confirm whether {_asset_names(undecided, 10)} can be reached from the internet: isolate if so.")

    others = [asset for asset in ctx.affected_assets if asset not in isolate]
    critical = [asset for asset in others if _is_critical(asset)]
    if critical:
        steps.append(
            f"Patch first: {_asset_names(critical, 10)} (business-critical, affected version). "
            f"Until then, {_interim_limit(result)}."
        )

    unclear = ctx.unverified_assets
    could_isolate = [a for a in _worth_isolating(result, unclear) if a.get("internet_facing")]
    if could_isolate:
        steps.append(
            f"Check the version on {_asset_names(could_isolate, 10)}: internet-facing, isolate if it is affected."
        )
    could_be_first = [asset for asset in unclear if _is_critical(asset) and asset not in could_isolate]
    if could_be_first:
        steps.append(
            f"Check the version on {_asset_names(could_be_first, 10)}: business-critical, patch first if it is affected."
        )

    unclear = [asset for asset in unclear if asset not in could_isolate + could_be_first]
    normal = [asset for asset in others if not _is_critical(asset)]
    if normal:
        steps.append(f"{'Then patch' if steps else 'Patch'}: {_asset_names(normal, 10)}.")
    if unclear:
        steps.append(f"Check the version on {_asset_names(unclear, 10)}: patch if it is affected.")
    if ctx.possible_assets:
        steps.append(f"Check which product runs on {_asset_names(ctx.possible_assets, 10)}: it may be the affected one.")
    return steps


def _interim_limit(result: EnrichmentResult) -> str:
    """What lowers the risk on an asset that has to keep running."""
    if result.attack_vector == "LOCAL":
        return "limit who can log in to it or run programs on it"
    if result.attack_vector == "PHYSICAL":
        return "limit who can physically access it"
    return "allow network access only from the systems and people that need it"


def _not_affected_reasons(ctx: AssetContext) -> list[str]:
    reasons = [
        "No asset in the current inventory runs an affected version of this CVE's products.",
        "Note: this is as complete as the inventory, not a guarantee the organization is unaffected.",
    ]
    if ctx.components_unknown:
        reasons.append(f"Bundled components were not checked: {ctx.components_unknown} asset(s) do not list them.")
    return reasons


def _kev_reasons(result: EnrichmentResult) -> list[str]:
    """What CISA says about a vulnerability that is being exploited."""
    reasons = ["Listed in the CISA Known Exploited Vulnerabilities (KEV) catalog."]
    if result.cisa_kev_due_date:
        reasons.append(f"CISA remediation due date: {result.cisa_kev_due_date}.")
    if result.cisa_kev_ransomware_use:
        reasons.append("CISA records known ransomware campaign use of this vulnerability.")
    entry = result.sources.get("cisa_kev")
    action = entry.get("required_action") if isinstance(entry, dict) else None
    if action:
        reasons.append(f"CISA's required action: {action}")
    return reasons


def _signal_reasons(result: EnrichmentResult) -> list[str]:
    """Severity and likelihood, and which of them is missing and why."""
    reasons = []
    if result.cvss_score is not None:
        source = result.cvss_source or "NVD"
        reasons.append(f"CVSS base score is {result.cvss_score} ({result.severity or 'unrated'}), from {source}.")
    elif "nvd" in result.failed_sources or "nvd" not in result.sources:
        reasons.append(f"No CVSS score from NVD: {result.errors.get('nvd') or 'not checked'}.")
    else:
        reasons.append("No CVSS score: NVD has not rated this CVE yet.")
    if result.epss_score is not None:
        rank = f", higher than {int(result.epss_percentile * 100)}% of all CVEs" if result.epss_percentile else ""
        reasons.append(f"EPSS estimates a {result.epss_score:.1%} chance of exploitation in the next 30 days{rank}.")
    else:
        reasons.append(f"EPSS: {result.errors.get('epss') or 'not checked'}.")
    reasons.append(
        "Not in the CISA KEV catalog." if _kev_checked(result)
        else "CISA KEV, the list of exploited CVEs, was not checked: "
             f"{result.errors.get('cisa_kev') or 'not selected'}."
    )
    return reasons


def _decide(result: EnrichmentResult, ctx: AssetContext) -> tuple[Decision, list[str]]:
    """Apply the rule table and return the decision with its reasons."""
    reasons: list[str] = []
    if ctx.ruled_out_assets:
        reasons.append(
            "Runs the product in a version that NVD does not list as affected: "
            f"{_asset_names(ctx.ruled_out_assets, 10, with_version=True)}."
        )

    # 1. "Not affected" — only when the inventory could be compared completely.
    if ctx.exposure == "none":
        return Decision.NOT_AFFECTED, reasons + _not_affected_reasons(ctx)

    if ctx.affected_assets:
        reasons.append(f"An affected version runs on: {_asset_names(ctx.affected_assets, 10, with_version=True)}.")

    # 2. CISA KEV is a hard floor: never "Monitor" once listed.
    if result.cisa_kev:
        reasons += _kev_reasons(result)
        reasons += _isolation_reasons(result, ctx)
        if _to_isolate(result, ctx):
            reasons.append("Exploitation is confirmed — isolate pending remediation.")
            return Decision.ISOLATE, reasons
        reasons.append("Patch per CISA's required action; KEV listing alone always warrants remediation.")
        return Decision.PATCH, reasons

    # 3. Not KEV-listed — weigh CVSS severity and EPSS exploit probability.
    reasons += _signal_reasons(result)
    if _is_severe(result):
        reasons += _isolation_reasons(result, ctx)
        if _to_isolate(result, ctx):
            reasons.append("High risk on a business-critical asset — isolate pending remediation.")
            return Decision.ISOLATE, reasons
        reasons.append("Severity and/or predicted exploitation likelihood is high — patch promptly.")
        return Decision.PATCH, reasons

    elevated = (result.cvss_score or 0.0) >= 7.0 or (result.epss_score or 0.0) >= 0.1
    if elevated and any(map(_is_critical, ctx.affected_assets)):
        reasons.append("Elevated severity/exploitation signal and an affected version on a critical asset — patch.")
        return Decision.PATCH, reasons
    if elevated and any(asset.get("internet_facing") and _is_critical(asset) for asset in ctx.unverified_assets):
        reasons.append("Elevated severity/exploitation signal on an internet-facing, critical asset — patch.")
        return Decision.PATCH, reasons

    # 4. Waiting is only advised on a complete picture: a missing answer could
    # be the one that says the CVE is being exploited.
    unrated = result.cvss_score is None and (result.epss_score is None or "nvd" not in result.sources)
    if unrated or not _kev_checked(result):
        reasons.append("Too little was answered to advise waiting — run the lookup again before deciding.")
        return Decision.UNDETERMINED, reasons
    if not elevated:
        reasons.append("No known exploitation, and no high severity or likelihood — monitor.")
    elif ctx.matched_assets:
        reasons.append("Severity/exploitation signal is elevated but exposure is limited — monitor for change.")
    else:
        reasons.append(
            "Severity/exploitation signal is elevated but no exposed asset is confirmed — monitor for change."
        )
    return Decision.MONITOR, reasons
