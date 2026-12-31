"""Unit tests for CVE-to-asset correlation heuristics."""

from __future__ import annotations

import pytest

from src.decision.asset_correlation import correlate
from src.decision.cve_decision import Decision, decide
from src.models import IOC, IOCType, EnrichmentResult


def _result(products):
    r = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE))
    r.affected_products = products
    return r


class TestCorrelation:
    def test_no_affected_products_reports_no_product_data(self):
        ctx = correlate(_result([]), [{"product": "Apache Log4j2", "criticality": "high"}])
        assert ctx.has_product_data is False

    def test_no_assets_reports_no_product_data(self):
        ctx = correlate(_result(["Apache Log4j2"]), [])
        assert ctx.has_product_data is False

    def test_matching_product_found(self):
        assets = [{"product": "Apache Log4j", "criticality": "critical", "internet_facing": 1}]
        ctx = correlate(_result(["Apache Log4j2"]), assets)
        assert ctx.matched is True
        assert ctx.any_internet_facing is True
        assert ctx.highest_criticality == "critical"

    def test_no_matching_product(self):
        assets = [{"product": "nginx", "criticality": "high", "internet_facing": 0}]
        ctx = correlate(_result(["Apache Log4j2"]), assets)
        assert ctx.matched is False
        assert ctx.has_product_data is True

    def test_asset_without_product_field_is_ignored(self):
        assets = [{"product": "", "criticality": "high"}]
        ctx = correlate(_result(["Apache Log4j2"]), assets)
        assert ctx.matched is False

    def test_highest_criticality_picked_across_matches(self):
        assets = [
            {"product": "Log4j", "criticality": "low", "internet_facing": 0},
            {"product": "Apache Log4j Core", "criticality": "critical", "internet_facing": 0},
        ]
        ctx = correlate(_result(["Apache Log4j2"]), assets)
        assert ctx.highest_criticality == "critical"

    def test_short_generic_tokens_do_not_false_positive(self):
        # "io" / "js" style short tokens are below the 3-char threshold.
        assets = [{"product": "io", "criticality": "low"}]
        ctx = correlate(_result(["Some Big Product"]), assets)
        assert ctx.matched is False


def _cpe_result(*products, truncated=False):
    r = _result([])
    r.affected_cpe_products = list(products)
    r.affected_products_truncated = truncated
    r.cisa_kev = True
    return r


def _asset(product, hostname="web1", components="none"):
    return {
        "hostname": hostname, "product": product, "components": components,
        "criticality": "critical", "internet_facing": 1,
    }


class TestProductMatching:
    @pytest.mark.parametrize(("asset_product", "cpe", "expected"), [
        # The asset names the affected product.
        ("Apache Log4j2 Core", "apache:log4j", "confirmed"),
        ("Log4j 2.14", "apache:log4j", "confirmed"),
        ("Windows Server 2019", "microsoft:windows server 2019", "confirmed"),
        ("Red Hat Enterprise Linux 8", "redhat:enterprise linux", "confirmed"),
        ("Palo Alto Networks PAN-OS", "paloaltonetworks:pan-os", "confirmed"),
        ("MSSQL", "microsoft:sql server", "confirmed"),
        ("NGINX Open Source", "f5:nginx", "confirmed"),
        # Less specific than NVD, or a different vendor: needs an analyst.
        ("Siemens Desigo 5.1", "siemens:desigo cc advanced reports", "possible"),
        ("Windows Server", "microsoft:windows server 2019", "possible"),
        ("F5", "f5:big-ip access policy manager", "possible"),
        ("IBM HTTP Server", "apache:http server", "possible"),
        # Same vendor, other product name: never escalates, but may be the
        # affected product under its commercial name, so it is not ruled out.
        ("Apache HTTP Server", "apache:log4j", "unknown"),
        ("Microsoft SQL Server 2016", "microsoft:windows server 2019", "unknown"),
        ("Oracle Java SE 8", "oracle:jre", "unknown"),
        ("Java", "oracle:jdk", "unknown"),
        ("Fortinet FortiGate 100F", "fortinet:fortios", "unknown"),
        ("RHEL 8", "redhat:enterprise linux", "confirmed"),
        # Same family: Spring Boot ships Spring Framework.
        ("Spring Boot", "vmware:spring framework", "unknown"),
        ("Pivotal Spring Boot 2.6", "vmware:spring framework", "unknown"),
        ("Spring Framework 5", "vmware:spring framework", "confirmed"),
        # A separate product whose name extends the affected one.
        ("Cisco IOS XE 17", "cisco:ios", "unknown"),
        ("IOS-XR", "cisco:ios", "unknown"),
        ("Visual Studio Code", "microsoft:visual studio", "unknown"),
        ("Cisco IOS XE 17", "cisco:ios xe", "confirmed"),
        ("Cisco IOS 15.2", "cisco:ios", "confirmed"),
        ("Cisco IOS", "cisco:ios xe", "possible"),
        # Several products in one cell are compared one by one.
        ("nginx; Siemens Desigo", "siemens:desigo cc", "possible"),
        ("nginx, Apache Log4j", "apache:log4j", "confirmed"),
        # Explicitly another release, or nothing in common.
        ("Windows Server 2019", "microsoft:windows server 2016", "none"),
        ("Microsoft Windows Server 2019", "microsoft:windows server 2016", "none"),
        ("Windows Server 2019", "microsoft:windows 11 23h2", "none"),
        ("Windows Server 2019", "microsoft:windows server 2012 r2", "none"),
        ("Windows 11 23H2", "microsoft:windows 11 23h2", "confirmed"),
        ("nginx", "apache:http server", "none"),
        ("Barracuda Web Filter", "acme:web gateway", "none"),
        # The same name written differently.
        ("F5 BIGIP", "f5:big-ip", "confirmed"),
        ("PANOS", "paloaltonetworks:pan-os", "confirmed"),
        ("Postgre SQL 14", "postgresql:postgresql", "confirmed"),
        ("WinSrv 2019", "microsoft:windows server 2019", "confirmed"),
        ("Zoho Desktop Central", "zohocorp:manageengine desktop central", "unknown"),
        ("Zoho Mail", "zohocorp:manageengine desktop central", "unknown"),
        # A typo is recognized but never confirms a match.
        ("Ngnix", "f5:nginx", "possible"),
        ("Drpual Core", "drupal:drupal", "possible"),
        ("Micorsoft Exchange", "microsoft:exchange server", "unknown"),
        # CPE names are compared exactly.
        ("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", "apache:log4j", "confirmed"),
        ("cpe:/a:apache:http_server:2.4", "apache:http server", "confirmed"),
        ("cpe:2.3:o:cisco:ios_xe:17.3:*:*:*:*:*:*:*", "cisco:ios", "none"),
        ("cpe:2.3:a:f5:nginx:1.20:*:*:*:*:*:*:*; Apache Log4j", "apache:log4j", "confirmed"),
        # Nothing usable to compare.
        ("Unknown", "apache:log4j", "unknown"),
        ("N/A", "apache:log4j", "unknown"),
        ("none", "apache:log4j", "unknown"),
        ("Server", "apache:http server", "unknown"),
        ("", "apache:log4j", "unknown"),
        (None, "apache:log4j", "unknown"),
    ])
    def test_exposure(self, asset_product, cpe, expected):
        assert correlate(_cpe_result(cpe), [_asset(asset_product)]).exposure == expected


class TestMissingDataIsNotAbsence:
    def test_asset_without_product_prevents_not_affected(self):
        ctx = correlate(_cpe_result("apache:log4j"), [_asset("nginx"), _asset(None, "db1")])
        card = decide(_cpe_result("apache:log4j"), ctx)
        assert card.decision == Decision.PATCH
        assert card.exposure == "unknown"
        assert "1 inventory asset(s)" in card.exposure_note

    def test_truncated_product_list_prevents_not_affected(self):
        result = _cpe_result("apache:log4j", truncated=True)
        card = decide(result, correlate(result, [_asset("nginx")]))
        assert card.decision == Decision.PATCH
        assert "incomplete" in card.exposure_note

    def test_cached_result_from_older_release_with_capped_list_is_incomplete(self):
        result = _result([f"Vendor{chr(97 + i)} Product{chr(97 + i)}" for i in range(20)])
        assert correlate(result, [_asset("nginx")]).exposure == "unknown"

    def test_possible_match_names_host_and_does_not_isolate(self):
        result = _cpe_result("siemens:desigo cc")
        card = decide(result, correlate(result, [_asset("Siemens Desigo", "bms1")]))
        assert card.decision == Decision.PATCH
        assert "bms1" in card.exposure_note
        assert card.exposure_note in card.reasons
        assert card.to_dict()["exposure"] == "possible"

    def test_fully_compared_inventory_still_reports_not_affected(self):
        result = _cpe_result("apache:log4j")
        card = decide(result, correlate(result, [_asset("nginx"), _asset("PostgreSQL 14")]))
        assert card.decision == Decision.NOT_AFFECTED
        assert card.exposure_note is None

    def test_confirmed_match_still_reports_open_questions(self):
        result = _cpe_result("siemens:desigo cc", "apache:log4j")
        assets = [_asset("Log4j", "app1"), _asset("Siemens Desigo", "bms1"), _asset(None, "db1")]
        card = decide(result, correlate(result, assets))
        assert (card.decision, card.exposure) == (Decision.ISOLATE, "confirmed")
        assert "bms1" in card.exposure_note and "app1" not in card.exposure_note
        assert "1 inventory asset(s)" in card.exposure_note

    def test_same_vendor_product_is_named_but_does_not_isolate(self):
        result = _cpe_result("apache:log4j")
        card = decide(result, correlate(result, [_asset("Apache HTTP Server", "web9")]))
        assert card.decision == Decision.PATCH
        assert "web9" in card.exposure_note

    def test_missing_nvd_products_are_reported_when_inventory_exists(self):
        result = _result([])
        assert "could not be checked" in decide(result, correlate(result, [_asset("nginx")])).exposure_note
        assert decide(result, correlate(result, [])).exposure_note is None

    def test_older_cached_list_with_repeated_names_is_still_incomplete(self):
        result = _result(["Vendor Product", "Vendor Product2"] * 10)
        assert correlate(result, [_asset("nginx")]).exposure == "unknown"

    @pytest.mark.parametrize(("product", "cpe"), [
        ("Spring Boot", "vmware:spring framework"),
        ("Cisco IOS XE", "cisco:ios"),
    ])
    def test_related_product_is_patched_and_named(self, product, cpe):
        result = _cpe_result(cpe)
        card = decide(result, correlate(result, [_asset(product, "edge1")]))
        assert card.decision == Decision.PATCH
        assert "edge1" in card.exposure_note


class TestBundledComponents:
    def test_application_name_does_not_clear_a_library_cve(self):
        result = _cpe_result("apache:log4j")
        card = decide(result, correlate(result, [_asset("Spring Boot", components=None)]))
        assert (card.decision, card.exposure) == (Decision.PATCH, "unknown")
        assert "1 inventory asset(s) do not list their components" in card.exposure_note

    @pytest.mark.parametrize("components", [
        "log4j-core 2.14.1; spring-core", "org.apache.logging.log4j:log4j-core:2.14.1",
        "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
    ])
    def test_listed_component_is_matched(self, components):
        result = _cpe_result("apache:log4j")
        assert correlate(result, [_asset("Spring Boot", components=components)]).exposure == "confirmed"
        # Components are enough even when the product itself is not named.
        assert correlate(result, [_asset(None, components=components)]).exposure == "confirmed"

    @pytest.mark.parametrize("components", ["none", "logback 1.4; spring-core"])
    def test_listed_components_can_rule_a_library_out(self, components):
        result = _cpe_result("apache:log4j")
        assert correlate(result, [_asset("Billing", components=components)]).exposure == "none"

    @pytest.mark.parametrize("components", ["", "unknown", "N/A"])
    def test_placeholders_are_not_a_component_list(self, components):
        result = _cpe_result("openssl:openssl")
        assert correlate(result, [_asset("Billing", components=components)]).exposure == "unknown"

    def test_product_listed_by_many_vendors_counts_as_bundled(self):
        vendors = [f"vendor{letter}:tool{letter}" for letter in "abcde"]
        assert correlate(_cpe_result(*vendors), [_asset("nginx", components=None)]).exposure == "unknown"
        assert correlate(_cpe_result(*vendors[:4]), [_asset("nginx", components=None)]).exposure == "none"

    def test_ordinary_product_is_still_ruled_out_with_a_caveat(self):
        result = _cpe_result("microsoft:exchange server")
        card = decide(result, correlate(result, [_asset("nginx", components=None)]))
        assert card.decision == Decision.NOT_AFFECTED
        assert any("Bundled components were not checked" in reason for reason in card.reasons)


def test_name_used_by_cisa_prevents_ruling_an_asset_out():
    result = _cpe_result("apple:iphone os")
    assert correlate(result, [_asset("iOS 17")]).exposure == "none"
    result.sources["cisa_kev"] = {"vendor_project": "Apple", "product": "iOS"}
    assert correlate(result, [_asset("iOS 17")]).exposure == "unknown"
    assert correlate(result, [_asset("nginx")]).exposure == "none"
