"""Missing or differently written inventory data must never read as "Not affected"."""

from __future__ import annotations

import pytest

from src.assets.importer import AssetImportError, AssetImporter
from src.decision.asset_correlation import correlate
from src.decision.cve_decision import Decision, decide
from src.models import IOC, AssetRecord, EnrichmentResult, IOCType
from src.storage import InvestigationStore

WINDOWS_10 = ["microsoft:windows 10 21h2", "microsoft:windows 10 22h2"]
CHECKED = {"nvd": {}, "epss": {}, "cisa_kev": {"listed": False}}


def _result(*products, **fields):
    result = EnrichmentResult(ioc=IOC("CVE-2024-0001", IOCType.CVE), sources=dict(CHECKED))
    result.affected_cpe_products = list(products)
    result.affected_versions = {product: ["*"] for product in products}  # names are compared here, not versions
    for name, value in fields.items():
        setattr(result, name, value)
    return result


def _asset(product, components="none", **fields):
    return {"hostname": "h1", "product": product, "components": components,
            "criticality": "critical", "internet_facing": True, **fields}


def _exposure(products, product, components="none"):
    products = [products] if isinstance(products, str) else products
    return correlate(_result(*products), [_asset(product, components)]).exposure


@pytest.mark.parametrize(("products", "text", "expected"), [
    # Build and internal version numbers say nothing against a release name.
    (WINDOWS_10, "Windows 10 Pro 10.0.19045", "possible"),
    ("microsoft:windows 11 23h2", "Windows 11 22631", "possible"),
    ("microsoft:windows 11 23h2", "Windows 10.0.22631", "possible"),
    ("microsoft:sql server 2019", "SQL Server 15.0", "possible"),
    ("microsoft:visual studio 2022", "Visual Studio 17.4", "possible"),
    ("microsoft:windows server 2012", "Windows 2012 R2", "possible"),
    ("microsoft:windows server 2012", "Windows Server 2012 R2", "confirmed"),
    # Releases named the same way still rule each other out.
    ("microsoft:sql server 2022", "SQL Server 2019", "none"),
    (WINDOWS_10, "Windows 11 Pro 23H2", "none"),
    (WINDOWS_10, "Windows Server 2022", "none"),
    ("microsoft:windows server 2019", "Windows 10", "none"),
    # Shorthand.
    ("microsoft:windows server 2019", "W2K19", "confirmed"),
    ("microsoft:windows server 2008", "Win2k8", "confirmed"),
    ("microsoft:windows server 2019", "WS2019", "confirmed"),
    # What an operating system or appliance ships without saying so.
    ("microsoft:server message block", "Windows Server 2012 R2", "unknown"),
    ("linux:linux kernel", "Ubuntu 22.04", "unknown"),
    ("openbsd:openssh", "Debian 12", "unknown"),
    ("microsoft:windows server 2019", "Exchange 2019", "unknown"),
    ("fortinet:fortios", "FGT-60F", "unknown"),
    ("paloaltonetworks:pan-os", "PA-3220", "unknown"),
    ("cisco:ios xe", "Catalyst 9300", "unknown"),
    ("ivanti:connect secure", "Pulse Secure", "unknown"),
    ("vmware:esxi", "vSphere 7", "unknown"),
    ("google:chrome", "Microsoft Edge 120", "unknown"),
    ("oracle:jdk", "OpenJDK 8", "unknown"),
    # A role is not a product.
    ("f5:nginx", "Web server", "unknown"),
    ("f5:nginx", "Linux server", "unknown"),
    ("f5:nginx", "نظام داخلي", "unknown"),
    # A plug-in is not the product that it is named after.
    ("jenkins:git", "Git 2.40", "possible"),
    # CPE names whose vendor, part or release differ.
    ("f5:nginx", "cpe:2.3:a:nginx:nginx:1.18.0", "possible"),
    ("vmware:spring framework", "cpe:2.3:a:pivotal_software:spring_framework:5.3.0", "possible"),
    ("netgear:r7000 firmware", "cpe:/h:netgear:r7000", "possible"),
    (WINDOWS_10, "cpe:2.3:o:microsoft:windows_10:22h2:*:*:*:*:*:*:*", "possible"),
    ("apache:log4j", "cpe:2.3:a:apache:tomcat:9.0", "none"),
])
def test_product_text(products, text, expected):
    assert _exposure(products, text) == expected


@pytest.mark.parametrize(("product", "package"), [
    ("openssl:openssl", "libssl3 3.0.2"), ("tukaani:xz", "liblzma5"), ("gnu:glibc", "libc6 2.31"),
    ("zlib:zlib", "zlib1g"), ("haxx:curl", "libcurl4"), ("apache:log4j", "liblog4j2-java"),
    ("libexpat project:libexpat", "expat"), ("sqlite:sqlite", "libsqlite3-0"), ("nodejs:node.js", "node 18"),
])
def test_package_names_are_never_ruled_out(product, package):
    assert _exposure(product, "Shop", package) in {"possible", "confirmed"}


def test_linux_system_software_is_ruled_out_on_windows_but_not_on_an_unnamed_system():
    assert _exposure("linux:linux kernel", "Windows Server 2019", None) == "none"
    assert _exposure("linux:linux kernel", "nginx", None) == "unknown"


def test_plugin_cve_is_not_ruled_out_on_its_platform():
    result = _result("vendorx:pluginx", affected_platforms=["wordpress"])
    assert correlate(result, [_asset("WordPress 6.4")]).exposure == "unknown"
    assert correlate(result, [_asset("nginx")]).exposure == "none"


def test_rows_that_could_not_be_imported_prevent_not_affected():
    result = _result("apache:log4j", cisa_kev=True)
    card = decide(result, correlate(result, [_asset("nginx")], unread_rows=2))
    assert card.decision == Decision.PATCH
    assert "2 row(s)" in card.exposure_note


class TestDecisionNeedsAnswers:
    @pytest.mark.parametrize(("missing", "word"), [("cisa_kev", "KEV"), ("nvd", "NVD")])
    def test_waiting_is_not_advised_without_the_answer(self, missing, word):
        result = _result(cvss_score=None if missing == "nvd" else 5.0, epss_score=0.01)
        del result.sources[missing]
        result.failed_sources.append(missing)
        result.errors[missing] = "timed out"
        card = decide(result)
        assert card.decision == Decision.UNDETERMINED
        assert any(word in reason and "timed out" in reason for reason in card.reasons)

    def test_likely_exploitation_is_patched_whatever_the_severity(self):
        assert decide(_result(cvss_score=5.0, epss_score=0.9)).decision == Decision.PATCH

    def test_exposed_and_critical_must_be_the_same_asset(self):
        result = _result("apache:log4j", cvss_score=9.8)
        apart = [_asset("Log4j", criticality="low"), _asset("Log4j", internet_facing=False)]
        assert decide(result, correlate(result, apart)).decision == Decision.PATCH
        assert decide(result, correlate(result, [_asset("Log4j")])).decision == Decision.ISOLATE

    def test_card_names_hosts_and_open_questions(self):
        result = _result("apache:log4j", cisa_kev=True, cisa_kev_due_date="2027-01-10")
        result.sources["cisa_kev"] = {"listed": True, "required_action": "Apply the update."}
        card = decide(result, correlate(result, [_asset("Log4j", internet_facing=None)]))
        text = " ".join(card.reasons)
        assert all(part in text for part in (
            "h1", "An affected version", "2027-01-10", "Apply the update.", "does not say whether",
        ))
        assert card.to_dict()["assets"][0]["match"] == "confirmed"


def _import(tmp_path, content, encoding="utf-8"):
    path = tmp_path / "assets.csv"
    path.write_bytes(content.encode(encoding))
    return AssetImporter().import_file(str(path))


class TestInventoryFiles:
    @pytest.mark.parametrize(("content", "encoding"), [
        ("hostname,criticality\nweb1,high\n", "utf-8-sig"),
        ("hostname,criticality\nweb1,high\n", "utf-16"),
        ("hostname;criticality\r\nweb1;high\r\n", "utf-8"),
        ("sep=;\r\nhostname;criticality\r\nweb1;high\r\n", "utf-8"),
        ("hostname\tcriticality\nweb1\thigh\n", "utf-8"),
        ("Host Name , Business-Criticality,,\nweb1,High,,\n,,,\n", "utf-8"),
    ])
    def test_common_file_formats(self, tmp_path, content, encoding):
        result = _import(tmp_path, content, encoding)
        assert [(a.hostname, a.criticality) for a in result.assets] == [("web1", "high")]
        assert not result.skipped_rows

    def test_unusual_names_and_addresses(self, tmp_path):
        result = _import(tmp_path, "host,ip,criticality\nweb_01,10.0.0.5:443,low\nخادم الملفات,,crit\n")
        assert [(a.hostname, a.ip_address, a.criticality) for a in result.assets] == [
            ("web_01", "10.0.0.5", "low"), ("خادم الملفات", None, "critical"),
        ]

    def test_skipped_rows_name_the_line_and_reason(self, tmp_path):
        result = _import(tmp_path, "host,criticality\nweb1,low\n\n=x,low\n")
        assert result.skipped_rows == [(4, "hostname field is invalid")]

    def test_operating_system_column_is_compared_too(self, tmp_path):
        result = _import(tmp_path, "host,criticality,product,os\nweb1,low,nginx,Windows Server 2019\n")
        assert result.assets[0].product == "nginx; Windows Server 2019"

    def test_unstated_exposure_survives_storage(self, tmp_path):
        store = InvestigationStore(str(tmp_path / "a.db"))
        store.replace_assets(
            [AssetRecord("high", hostname=name, internet_facing=value)
             for name, value in (("a", None), ("b", False), ("c", True))], "x.csv", unread_rows=3)
        assert [bool(a["internet_facing"]) if a["internet_facing"] is not None else None
                for a in store.list_assets()] == [None, False, True]
        assert store.unread_asset_rows() == 3

    def test_unreadable_header_is_refused(self, tmp_path):
        with pytest.raises(AssetImportError):
            _import(tmp_path, "a|b\n1|2\n")
