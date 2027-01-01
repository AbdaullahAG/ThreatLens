"""Version comparison: a wrong "affected" stops a service, a wrong "not affected" hides a hole."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from src.decision.asset_correlation import correlate
from src.decision.cve_decision import Decision, decide
from src.decision.versions import check_version, describe_rules, stated_version
from src.enrichers.nvd import NVDEnricher
from src.models import IOC, EnrichmentResult, IOCType

LOG4J = [">=2.0.1 <2.3.1", ">=2.4.0 <2.12.2", ">=2.13.0 <2.15.0", "=2.0", "=2.0 beta9"]
OPENSSL = [">=1.0.2 <1.0.2zd", ">=1.1.0 <1.1.1n", ">=3.0.0 <3.0.2"]
SQL_SERVER = ["=2012 sp4", "=2014 sp3", "=2016 sp2"]
IOS_XE = [">=16.12 <16.12.10a", ">=17.9 <17.9.4a"]


@pytest.mark.parametrize(("text", "product", "rules", "expected"), [
    ("Log4j 2.14.1", "log4j", LOG4J, True),
    ("log4j-core-2.14.1.jar", "log4j", LOG4J, True),
    ("log4j-core 2.17.1", "log4j", LOG4J, False),
    ("Log4j 1.2.17", "log4j", LOG4J, False),
    ("Log4j 2", "log4j", LOG4J, None),      # some 2.x are affected
    ("Log4j 2.14", "log4j", LOG4J, True),   # every 2.14.x is
    ("Log4j 2.12", "log4j", LOG4J, None),   # 2.12.2 is not
    ("Log4j", "log4j", LOG4J, None),
    ("Log4j 2.0-rc1", "log4j", ["<2.0"], None),
    # Patch letters.
    ("OpenSSL 1.1.1k", "openssl", OPENSSL, True),
    ("OpenSSL 1.1.1n", "openssl", OPENSSL, False),
    ("OpenSSL 1.1.1", "openssl", OPENSSL, None),  # the letter may have been left out
    ("OpenSSL 1.0.2u", "openssl", OPENSSL, True),
    ("OpenSSH 8.9p1", "openssh", [">=8.6 <9.8"], True),
    ("OpenSSH 9.8p1", "openssh", [">=8.6 <9.8"], False),
    ("IOS XE 17.9.3", "ios xe", IOS_XE, True),
    ("IOS XE 17.9.4", "ios xe", IOS_XE, None),
    ("IOS XE 17.9.5", "ios xe", IOS_XE, False),
    ("IOS 15.2(4)M3", "ios", ["=15.2(4)m3"], True),
    ("IOS 15.2(4)M3", "ios", ["=15.2"], None),
    # Several ways to count versions.
    ("SQL Server 15.0", "sql server", SQL_SERVER, False),
    ("SQL Server 2019 CU18", "sql server", SQL_SERVER, False),
    ("SQL Server 2016 SP2", "sql server", SQL_SERVER, True),
    ("SQL Server 2016", "sql server", SQL_SERVER, None),
    ("SQL Server 16", "sql server", SQL_SERVER, None),  # 2016, or the internal 16.0 of 2022
    ("MOVEit Transfer 13.0.7", "moveit transfer", ["<2021.0.7"], None),
    ("Java 8u301", "jdk", ["=1.8.0 update301"], None),
    ("JDK 17.0.2", "jdk", ["=1.8.0 update301"], False),
    ("Windows Server 2019 17763.1000", "windows server 2019", ["<10.0.17763.2029"], True),
    ("Windows Server 2019 10.0.17763.3000", "windows server 2019", ["<10.0.17763.2029"], False),
    ("Windows Server 2019 1809", "windows server 2019", ["<10.0.17763.2029"], None),
    ("NetScaler 13.1-48.47", "netscaler", [">=13.1 <13.1-49.13"], True),
    ("NetScaler 13.1-49.15", "netscaler", [">=13.1 <13.1-49.13"], False),
    # "11.0" of an operating system stands for every 11.x.
    ("Debian 11.5", "debian linux", ["=11.0"], None),
    ("Debian 12", "debian linux", ["=11.0"], False),
    ("Product 2.14.1", "product", ["<=2.14"], None),
    # What NVD does not say is not an answer, except "every version".
    ("nginx 1.18.0", "nginx", ["-"], None),
    ("nginx 1.18.0", "nginx", [], None),
    ("nginx", "nginx", ["*"], True),
    ("nginx 1.18.0 / 1.25.3", "nginx", ["<1.20.1"], None),
])
def test_stated_version(text, product, rules, expected):
    assert check_version(text, product, rules, product.split())[0] is expected


def test_numbers_of_the_name_are_not_versions():
    assert stated_version("7-Zip 23.01", {"7", "zip"}) == "23.01"
    assert stated_version("Windows Server 2019", {"2019"}) == ""
    assert describe_rules(["*", "-", "=1.0", ">=2 <3", "=4"]) == "every version, versions not stated, 1.0, >=2 <3, +1 more"
    assert describe_rules(LOG4J, "2.14.1") == ">=2.13.0 <2.15.0"
    assert describe_rules(OPENSSL, "3.0.9") == ">=3.0.0 <3.0.2"


def _match(**fields):
    return {"vulnerable": True, **fields}


def _nvd_result(*matches, vector="NETWORK"):
    cve = {
        "id": "CVE-2024-0001",
        "metrics": {"cvssMetricV31": [
            {"source": "nvd@nist.gov", "cvssData": {"baseScore": 9.8, "attackVector": vector}},
        ]},
        "configurations": [{"nodes": [{"cpeMatch": list(matches)}]}],
    }
    enricher = NVDEnricher(api_key=None, delay=0)
    enricher.get = MagicMock(return_value={"vulnerabilities": [{"cve": cve}]})
    result = enricher.enrich(IOC("CVE-2024-0001", IOCType.CVE), EnrichmentResult(ioc=IOC("CVE-2024-0001", IOCType.CVE)))
    result.cisa_kev = True
    return result


def _asset(product, components="none", **fields):
    return {"hostname": "h1", "product": product, "components": components,
            "criticality": "critical", "internet_facing": True, **fields}


def _sql_server():
    return _nvd_result(*(
        _match(criteria=f"cpe:2.3:a:microsoft:sql_server:{release}:*:*:*:*:x64:*")
        for release in ("2012:sp4:*", "2014:sp3:*", "2016:sp2:*")
    ))


def _log4j():
    return _nvd_result(_match(
        criteria="cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", versionStartIncluding="2.13.0", versionEndExcluding="2.15.0",
    ))


class TestFromNvdToDecision:
    def test_rules_are_read_from_nvd(self):
        assert _sql_server().affected_versions == {"microsoft:sql server": SQL_SERVER}
        assert _log4j().affected_versions == {"apache:log4j": [">=2.13.0 <2.15.0"]}
        assert _log4j().attack_vector == "NETWORK"

    def test_unreadable_limit_does_not_become_every_version(self):
        result = _nvd_result(_match(criteria="cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", versionEndExcluding=5))
        assert result.affected_versions == {"x:y": ["-"]}

    def test_critical_database_in_another_release_is_not_isolated(self):
        """CVE-2020-0618 affects SQL Server 2012 to 2016; 15.0 is SQL Server 2019."""
        result = _sql_server()
        card = decide(result, correlate(result, [_asset("MSSQL 15.0")]))
        assert card.decision == Decision.NOT_AFFECTED
        assert any("h1 (15.0;" in reason for reason in card.reasons)

    @pytest.mark.parametrize(("product", "components", "decision", "exposure"), [
        ("Shop", "log4j-core 2.14.1", Decision.ISOLATE, "confirmed"),
        ("Shop", "log4j-core 2.17.1; log4j-core 2.14.1", Decision.ISOLATE, "confirmed"),
        ("Shop", "log4j-core", Decision.PATCH, "possible"),
        ("Shop", "log4j-core 2.17.1", Decision.NOT_AFFECTED, "none"),
        ("Shop", "log4j-core 2.17.1; log4j", Decision.PATCH, "possible"),
        ("cpe:2.3:a:apache:log4j:2.14.1", "none", Decision.ISOLATE, "confirmed"),
        ("cpe:2.3:a:apache:log4j:2.17.1", "none", Decision.NOT_AFFECTED, "none"),
        # The version is that of Tomcat, so it says nothing about Log4j.
        ("Apache Log4j on Tomcat 9.0", "none", Decision.PATCH, "possible"),
        # A fixed version is no answer for an asset that lists no product.
        (None, "log4j-core 2.17.1", Decision.PATCH, "unknown"),
    ])
    def test_log4j(self, product, components, decision, exposure):
        result = _log4j()
        card = decide(result, correlate(result, [_asset(product, components)]))
        assert (card.decision, card.exposure) == (decision, exposure)

    def test_linux_distributions_fix_packages_without_a_new_version(self):
        result = _nvd_result(_match(
            criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionStartIncluding="8.6", versionEndExcluding="9.8",
        ))
        def exposure(product):
            return correlate(result, [_asset(product)]).exposure
        assert exposure("Ubuntu 22.04; OpenSSH 8.9p1") == "possible"
        assert exposure("OpenSSH 8.9p1") == "confirmed"

    def test_everyday_word_is_not_a_product_match_without_its_vendor(self):
        result = _nvd_result(_match(criteria="cpe:2.3:a:sap:commerce:*:*:*:*:*:*:*:*"))
        assert correlate(result, [_asset("Commerce")]).exposure == "possible"
        assert correlate(result, [_asset("SAP Commerce")]).exposure == "confirmed"


@pytest.mark.parametrize("text, expected", [
    ("SQL Server 2016 SP2", "affected"),
    ("MSSQL 2016 SP2", "affected"),
    ("Microsoft SQL Server 2016 (SP2) Enterprise x64", "affected"),
    ("SQL Server 2016 Service Pack 2 Standard Edition (64-bit)", "affected"),
    ("SQL Server 2016 SP2 Developer", "affected"),
    ("SQL Server 2016 SP2 CU17", "to check"),  # the update that holds the fix
    ("SQL Server 2016 SP3", "to check"),
    ("SQL Server 2016 Standard", "to check"),
    ("SQL Server 2019 Express", "ruled out"),
    ("SQL Server 2019 CU5", "ruled out"),
])
def test_release_notation_is_not_another_product(text, expected):
    result = EnrichmentResult(
        ioc=IOC("CVE-2020-0618", IOCType.CVE), affected_cpe_products=["microsoft:sql server"],
        affected_versions={"microsoft:sql server": ["=2012 sp4", "=2014 sp3", "=2016 sp2"]},
    )
    context = correlate(result, [{"hostname": "h1", "product": text, "components": "none"}])
    groups = {"affected": context.affected_assets, "to check": context.unverified_assets,
              "ruled out": context.ruled_out_assets}
    assert [name for name, assets in groups.items() if assets] == [expected]


def test_service_pack_is_shown_with_the_version():
    rules = ["=2014 sp3", "=2016 sp2"]
    assert check_version("SQL Server 2016 SP2", "sql server", rules, {"sql", "server"}) == (True, "2016 sp2")
    assert check_version("SQL Server Service Pack 2", "sql server", rules, {"sql", "server"}) == (None, "")
