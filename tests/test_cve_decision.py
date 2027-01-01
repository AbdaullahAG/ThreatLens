"""Unit tests for the deterministic CVE Decision Card logic."""

from __future__ import annotations

import pytest

from src.decision.cve_decision import AssetContext, Decision, Priority, decide
from src.models import IOC, IOCType, EnrichmentResult


def _cve_result(cve="CVE-2021-44228", **overrides) -> EnrichmentResult:
    result = EnrichmentResult(ioc=IOC(cve, IOCType.CVE), sources={"nvd": {}, "epss": {}, "cisa_kev": {"listed": False}})
    for key, value in overrides.items():
        setattr(result, key, value)
    return result


def _asset(**fields) -> dict:
    return {"hostname": "h1", "version": "1.0", "criticality": "critical", "internet_facing": True, **fields}


class TestNotAffected:
    def test_no_matching_asset_when_product_data_present(self):
        result = _cve_result(cvss_score=9.8, severity="CRITICAL")
        ctx = AssetContext(has_product_data=True)
        card = decide(result, ctx)
        assert card.decision == Decision.NOT_AFFECTED

    def test_kev_but_no_matching_asset_still_not_affected(self):
        """An inventory that was compared completely answers the question, KEV or not."""
        result = _cve_result(cisa_kev=True, cvss_score=10.0)
        ctx = AssetContext(has_product_data=True)
        card = decide(result, ctx)
        assert card.decision == Decision.NOT_AFFECTED

    def test_no_inventory_data_does_not_trigger_not_affected(self):
        result = _cve_result(cvss_score=2.0)
        ctx = AssetContext(has_product_data=False)
        card = decide(result, ctx)
        assert card.decision != Decision.NOT_AFFECTED

    def test_no_context_at_all_does_not_trigger_not_affected(self):
        result = _cve_result(cvss_score=2.0)
        card = decide(result, None)
        assert card.decision != Decision.NOT_AFFECTED


class TestKEVFloor:
    def test_kev_never_monitor_low_exposure(self):
        result = _cve_result(cisa_kev=True, cvss_score=3.0)
        card = decide(result, AssetContext())
        assert card.decision in {Decision.PATCH, Decision.ISOLATE}
        assert card.decision != Decision.MONITOR

    def test_kev_plus_internet_facing_critical_isolates(self):
        result = _cve_result(cisa_kev=True, cvss_score=9.8, cisa_kev_ransomware_use=True)
        ctx = AssetContext(has_product_data=True, affected_assets=[_asset()])
        card = decide(result, ctx)
        assert card.decision == Decision.ISOLATE
        assert any("ransomware" in r.lower() for r in card.reasons)

    def test_kev_without_exposure_is_patch(self):
        result = _cve_result(cisa_kev=True, cvss_score=7.5)
        ctx = AssetContext(has_product_data=True, affected_assets=[_asset(internet_facing=False, criticality="low")])
        card = decide(result, ctx)
        assert card.decision == Decision.PATCH


class TestIsolationNeedsFacts:
    """Isolating a healthy server stops a business, so a name alone is not enough."""

    KEV = {"cisa_kev": True, "cvss_score": 9.8}

    def _card(self, **context):
        fields = {**self.KEV, "attack_vector": context.pop("attack_vector", "NETWORK")}
        return decide(_cve_result(**fields), AssetContext(has_product_data=True, **context))

    def test_unknown_version_is_checked_before_isolating(self):
        card = self._card(unverified_assets=[_asset(version=None)])
        assert (card.decision, card.exposure) == (Decision.PATCH, "possible")
        assert card.next_steps == ["Check the version on h1: internet-facing, isolate if it is affected."]
        assert any("no version given" in reason for reason in card.reasons)

    def test_internal_asset_is_patched(self):
        card = self._card(affected_assets=[_asset(internet_facing=False)])
        assert (card.decision, card.exposure) == (Decision.PATCH, "confirmed")

    @pytest.mark.parametrize("vector", ["LOCAL", "PHYSICAL", "ADJACENT_NETWORK"])
    def test_attack_that_needs_access_is_patched(self, vector):
        card = self._card(affected_assets=[_asset()], attack_vector=vector)
        assert card.decision == Decision.PATCH
        assert any("cannot be attacked over the internet" in reason for reason in card.reasons)

    def test_one_affected_asset_is_named_among_others(self):
        card = self._card(affected_assets=[_asset(hostname="bad", version="1.2")], ruled_out_assets=[_asset(hostname="good")])
        assert card.decision == Decision.ISOLATE
        assert any("bad (1.2)" in reason for reason in card.reasons)
        assert {asset["hostname"]: asset["match"] for asset in card.assets} == {"bad": "confirmed", "good": "ruled out"}

    def test_severe_but_unexploited_needs_a_critical_asset(self):
        def decision(criticality):
            context = AssetContext(has_product_data=True, affected_assets=[_asset(criticality=criticality)])
            return decide(_cve_result(cvss_score=9.8, attack_vector="NETWORK"), context).decision
        assert (decision("high"), decision("low")) == (Decision.ISOLATE, Decision.PATCH)


class TestSeverityDriven:
    def test_high_cvss_high_epss_isolated_when_exposed(self):
        result = _cve_result(cvss_score=9.1, epss_score=0.8)
        ctx = AssetContext(has_product_data=True, affected_assets=[_asset()])
        card = decide(result, ctx)
        assert card.decision == Decision.ISOLATE

    def test_high_cvss_without_exposure_is_patch(self):
        result = _cve_result(cvss_score=9.5)
        card = decide(result, AssetContext())
        assert card.decision == Decision.PATCH

    def test_moderate_severity_internet_critical_is_patch(self):
        result = _cve_result(cvss_score=7.2)
        ctx = AssetContext(has_product_data=True, affected_assets=[_asset()])
        card = decide(result, ctx)
        assert card.decision == Decision.PATCH

    def test_moderate_severity_no_exposure_is_monitor(self):
        result = _cve_result(cvss_score=5.0)
        card = decide(result, AssetContext())
        assert card.decision == Decision.MONITOR

    def test_low_severity_is_monitor(self):
        result = _cve_result(cvss_score=2.1)
        card = decide(result, AssetContext())
        assert card.decision == Decision.MONITOR

    def test_no_cvss_data_defaults_to_monitor(self):
        result = _cve_result(epss_score=0.01)
        card = decide(result, AssetContext())
        assert card.decision == Decision.MONITOR
        assert any("no cvss" in r.lower() for r in card.reasons)

    def test_elevated_epss_alone_without_exposure_monitors(self):
        result = _cve_result(cvss_score=3.0, epss_score=0.3)
        card = decide(result, AssetContext())
        assert card.decision == Decision.MONITOR


class TestValidation:
    def test_non_cve_raises(self):
        result = EnrichmentResult(ioc=IOC("8.8.8.8", IOCType.IP))
        with pytest.raises(ValueError):
            decide(result)

    def test_decision_card_to_dict(self):
        result = _cve_result(cvss_score=9.8)
        card = decide(result, AssetContext())
        d = card.to_dict()
        assert d["cve_id"] == "CVE-2021-44228"
        assert d["decision"] == "Patch"
        assert isinstance(d["reasons"], list) and d["reasons"]


class TestPriorityAndNextSteps:
    """A "Patch" on the company database must not look like any other "Patch"."""

    def _card(self, *affected, unverified=(), **fields):
        fields = {"cisa_kev": True, "cvss_score": 9.8, "attack_vector": "NETWORK", **fields}
        return decide(_cve_result(**fields), AssetContext(
            has_product_data=True, affected_assets=list(affected), unverified_assets=list(unverified),
        ))

    def test_internal_critical_asset_is_first_and_limited(self):
        card = self._card(_asset(hostname="db", internet_facing=False))
        assert (card.decision, card.priority) == (Decision.PATCH, Priority.CRITICAL)
        assert card.next_steps == [
            "Patch first: db (business-critical, affected version). Until then, "
            "allow network access only from the systems and people that need it."
        ]

    @pytest.mark.parametrize("vector, advice", [("LOCAL", "log in"), ("PHYSICAL", "physically"), (None, "network access")])
    def test_limit_fits_the_kind_of_attack(self, vector, advice):
        assert advice in self._card(_asset(internet_facing=False), attack_vector=vector).next_steps[0]

    def test_steps_are_ordered_and_name_every_asset_once(self):
        card = self._card(
            _asset(hostname="pc", internet_facing=False, criticality="low"),
            _asset(hostname="db", internet_facing=False), _asset(hostname="web"),
            unverified=[_asset(hostname="old", internet_facing=False), _asset(hostname="edge")],
        )
        assert (card.decision, card.priority) == (Decision.ISOLATE, Priority.CRITICAL)
        starts = ["Isolate until patched: web.", "Patch first: db ", "Check the version on edge: internet-facing",
                  "Check the version on old: business-critical", "Then patch: pc."]
        assert len(card.next_steps) == len(starts)
        assert all(step.startswith(start) for step, start in zip(card.next_steps, starts))

    def test_unstated_exposure_is_asked_about(self):
        card = self._card(_asset(internet_facing=None))
        assert card.decision == Decision.PATCH
        assert card.next_steps[0] == "Confirm whether h1 can be reached from the internet: isolate if so."
        assert card.next_steps[1].startswith("Patch first: h1")

    def test_moderate_cve_on_an_affected_critical_asset_is_not_left_waiting(self):
        card = self._card(_asset(internet_facing=False), cisa_kev=False, cvss_score=8.1)
        assert (card.decision, card.priority) == (Decision.PATCH, Priority.HIGH)

    @pytest.mark.parametrize("fields, context, priority", [
        ({"cisa_kev": True}, {}, Priority.HIGH),
        ({"cvss_score": 9.8}, {}, Priority.MEDIUM),
        ({"cvss_score": 9.8}, {"affected_assets": [_asset(criticality="low")]}, Priority.HIGH),
        ({"cvss_score": 3.0}, {"affected_assets": [_asset()]}, Priority.LOW),
        ({"cisa_kev": True}, {"has_product_data": True}, Priority.NONE),
        ({"sources": {}}, {}, Priority.UNKNOWN),
    ])
    def test_other_priorities(self, fields, context, priority):
        card = decide(_cve_result(**fields), AssetContext(**context))
        assert card.priority == priority
        assert card.to_dict()["priority"] == priority.value

    def test_every_uncertain_asset_gets_a_step(self):
        card = decide(_cve_result(cisa_kev=True), AssetContext(
            has_product_data=True, unverified_assets=[_asset(hostname="pc", criticality="low", internet_facing=False)],
            possible_assets=[_asset(hostname="box")],
        ))
        assert card.next_steps == ["Check the version on pc: patch if it is affected.",
                                   "Check which product runs on box: it may be the affected one."]
