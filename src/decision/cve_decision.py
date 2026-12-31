"""
CVE Decision Card — deterministic, explainable triage recommendation.

Given a CVE's enrichment data (NVD CVSS, CISA KEV status, EPSS score) and,
optionally, correlated asset context (internet-facing exposure, business
criticality, whether any inventory asset actually runs the affected
product), produce one of four recommendations:

    Patch          — remediate on the normal patch cycle / urgently
    Isolate        — reduce exposure now (network-isolate / take offline)
                      while remediation is arranged
    Monitor        — no immediate action; watch for new signals
    Not affected   — no known matching asset in the current inventory
    Undetermined   — a source needed for the answer did not reply; ask again

This is intentionally a deterministic rule table, not a model or score —
every decision returns a human-readable ``reasons`` list explaining exactly
which inputs drove it, so an analyst can audit and challenge it.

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
* CISA KEV listing is treated as a hard floor: a KEV-listed CVE is never
  downgraded to "Monitor" by this function, matching the requirement that
  known-exploited vulnerabilities always receive at least a "Patch"
  recommendation.
* Asset matching itself (see ``src/decision/asset_correlation.py``) is a
  heuristic (hostname/IP/product string matching) and can both miss real
  matches and produce false positives; "Not affected" should be read as
  "no match found by the current heuristic", not an absolute guarantee.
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


@dataclass
class AssetContext:
    """
    Asset-correlation context for a single CVE, produced by
    ``src.decision.asset_correlation``.
    """
    # Whether NVD returned affected-product data *and* an asset inventory
    # was available to match against. When False, "matched" below is
    # meaningless and must not be used to infer "Not affected".
    has_product_data: bool = False
    matched: bool = False
    matched_assets: list[dict] = field(default_factory=list)
    any_internet_facing: bool = False
    highest_criticality: Optional[str] = None  # "critical" | "high" | "medium" | "low"
    # Assets whose product text is too vague to confirm or rule out a match.
    possible_assets: list[dict] = field(default_factory=list)
    # Assets that could not be compared because they have no product data.
    unidentified_assets: int = 0
    # False when NVD's affected-product list was cut short.
    product_list_complete: bool = True

    # Assets running a differently named product of an affected vendor or family.
    related_assets: list[dict] = field(default_factory=list)
    # True when an inventory exists but no affected-product data was returned.
    inventory_unchecked: bool = False

    # True when the CVE is about software commonly shipped inside other products.
    bundled_component: bool = False
    # Assets not confirmed as affected whose bundled components are not listed.
    components_unknown: int = 0
    # Inventory rows that could not be imported, so nothing is known about them.
    unread_rows: int = 0

    @property
    def exposed_and_critical(self) -> bool:
        """Whether one matched asset is both internet-facing and business-critical."""
        if self.matched_assets:
            return any(
                asset.get("internet_facing") and asset.get("criticality") in _CRITICAL_CRITICALITY
                for asset in self.matched_assets
            )
        return self.any_internet_facing and self.highest_criticality in _CRITICAL_CRITICALITY

    @property
    def exposure(self) -> str:
        """Summarize the correlation as confirmed, possible, unknown or none."""
        if self.matched:
            return "confirmed"
        if self.possible_assets:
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


def _asset_names(assets: list[dict], limit: int = 3) -> str:
    names = [str(asset.get("hostname") or asset.get("ip_address") or "unnamed asset") for asset in assets]
    extra = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + extra


_CRITICAL_CRITICALITY = {"critical", "high"}


@dataclass
class CVEDecisionCard:
    cve_id: str
    decision: Decision
    reasons: list[str]
    exposure: str = "unknown"  # "confirmed" | "possible" | "unknown" | "none"
    exposure_note: Optional[str] = None
    assets: list[dict] = field(default_factory=list)  # each with its "match" level

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "decision": self.decision.value,
            "reasons": list(self.reasons),
            "exposure": self.exposure,
            "assets": [dict(asset) for asset in self.assets],
        }

_ASSET_FIELDS = (
    "hostname", "ip_address", "criticality", "internet_facing", "owner", "product", "components",
)
MAX_CARD_ASSETS = 200  # per match level


def _card_assets(ctx: AssetContext) -> list[dict]:
    """The assets behind a decision, without database and file details."""
    groups = (("confirmed", ctx.matched_assets), ("possible", ctx.possible_assets), ("related", ctx.related_assets))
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
    )


def _decide(result: EnrichmentResult, ctx: AssetContext) -> tuple[Decision, list[str]]:
    """Apply the rule table and return the decision with its reasons."""
    reasons: list[str] = []

    # ------------------------------------------------------------------
    # 1. "Not affected" — only when correlation is actually informative.
    # ------------------------------------------------------------------
    if ctx.exposure == "none":
        reasons.append(
            "No asset in the current inventory matches this CVE's affected products/vendor."
        )
        reasons.append(
            "Note: this reflects the asset-matching heuristic and inventory completeness, "
            "not a guarantee the organization is unaffected."
        )
        if ctx.components_unknown:
            reasons.append(
                f"Bundled components were not checked: {ctx.components_unknown} asset(s) do not list them."
            )
        return Decision.NOT_AFFECTED, reasons

    if ctx.matched_assets:
        reasons.append(
            f"The affected product runs on: {_asset_names(ctx.matched_assets, 10)}. "
            "Versions are not compared, so check that the installed one is affected."
        )

    # ------------------------------------------------------------------
    # 2. CISA KEV is a hard floor: never "Monitor" once listed.
    # ------------------------------------------------------------------
    if result.cisa_kev:
        reasons.append("Listed in the CISA Known Exploited Vulnerabilities (KEV) catalog.")
        if result.cisa_kev_due_date:
            reasons.append(f"CISA remediation due date: {result.cisa_kev_due_date}.")
        if result.cisa_kev_ransomware_use:
            reasons.append("CISA records known ransomware campaign use of this vulnerability.")

        entry = result.sources.get("cisa_kev")
        action = entry.get("required_action") if isinstance(entry, dict) else None
        if action:
            reasons.append(f"CISA's required action: {action}")

        escalate = ctx.any_internet_facing or (ctx.highest_criticality in _CRITICAL_CRITICALITY)
        if escalate:
            if ctx.any_internet_facing:
                reasons.append("A matched asset is internet-facing.")
            if ctx.highest_criticality in _CRITICAL_CRITICALITY:
                reasons.append(f"Matched asset criticality is '{ctx.highest_criticality}'.")
            reasons.append("Exploitation is confirmed and exposure is significant — isolate pending remediation.")
            return Decision.ISOLATE, reasons

        reasons.append("Patch per CISA's required action; KEV listing alone always warrants remediation.")
        return Decision.PATCH, reasons

    # ------------------------------------------------------------------
    # 3. Not KEV-listed — weigh CVSS severity and EPSS exploit probability.
    # ------------------------------------------------------------------
    cvss = result.cvss_score
    epss = result.epss_score

    high_severity = cvss is not None and cvss >= 9.0
    likely_exploited = epss is not None and epss >= 0.5
    moderate_severity = cvss is not None and cvss >= 7.0
    elevated_epss = epss is not None and epss >= 0.1

    if cvss is not None:
        source = result.cvss_source or "NVD"
        reasons.append(f"CVSS base score is {cvss} ({result.severity or 'unrated'}), from {source}.")
    elif "nvd" in result.failed_sources or "nvd" not in result.sources:
        reasons.append(f"No CVSS score from NVD: {result.errors.get('nvd') or 'not checked'}.")
    else:
        reasons.append("No CVSS score: NVD has not rated this CVE yet.")
    if epss is not None:
        percentile = f", higher than {result.epss_percentile:.0%} of all CVEs" if result.epss_percentile else ""
        reasons.append(f"EPSS estimates a {epss:.1%} chance of exploitation in the next 30 days{percentile}.")
    else:
        reasons.append(f"EPSS: {result.errors.get('epss') or 'not checked'}.")
    kev_checked = _kev_checked(result)
    reasons.append(
        "Not in the CISA KEV catalog." if kev_checked
        else f"CISA KEV, the list of exploited CVEs, was not checked: "
             f"{result.errors.get('cisa_kev') or 'not selected'}."
    )

    if high_severity or likely_exploited:
        if ctx.exposed_and_critical:
            reasons.append("A matched asset is internet-facing and business-critical.")
            reasons.append("High risk plus significant exposure — isolate pending remediation.")
            return Decision.ISOLATE, reasons
        reasons.append("Severity and/or predicted exploitation likelihood is high — patch promptly.")
        return Decision.PATCH, reasons

    if (moderate_severity or elevated_epss) and ctx.exposed_and_critical:
        reasons.append("Elevated severity/exploitation signal on an internet-facing, critical asset — patch.")
        return Decision.PATCH, reasons

    # Waiting is only advised on a complete picture: a missing answer could
    # be the one that says the CVE is being exploited.
    if not kev_checked or (cvss is None and (epss is None or "nvd" not in result.sources)):
        reasons.append("Too little was answered to advise waiting — run the lookup again before deciding.")
        return Decision.UNDETERMINED, reasons

    if moderate_severity or elevated_epss:
        reasons.append(
            "Severity/exploitation signal is elevated but exposure is limited — monitor for change."
            if ctx.matched else
            "Severity/exploitation signal is elevated but no exposed asset is confirmed — monitor for change."
        )
        return Decision.MONITOR, reasons

    reasons.append("No known exploitation, and no high severity or likelihood — monitor.")
    return Decision.MONITOR, reasons
