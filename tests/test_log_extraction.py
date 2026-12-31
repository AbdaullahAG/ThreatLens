"""What is, and is not, read out of logs, whoever wrote them."""

from __future__ import annotations

import json
import time

import pytest

from src.parsers.ioc_parser import IOCParser
from src.parsers.jsonl import JSONLParser
from src.parsers.suricata import SuricataParser
from src.parsers.sysmon import SysmonParser
from src.parsers.zeek import ZeekParser


def _values(text, **options):
    return [ioc.value for ioc in IOCParser(**options).parse_text(text).iocs]


@pytest.mark.parametrize(("text", "expected"), [
    # The whole host, not the brand name in front of it.
    ("visit paypal.com.login-verify.top now", ["paypal.com.login-verify.top"]),
    ("evil.icu evil.shop evil.zone", ["evil.icu", "evil.shop", "evil.zone"]),
    # Version numbers are not addresses.
    ("Mozilla/5.0 Chrome/124.0.0.0 Safari/537.36", []),
    ("build 1.2.3.4.5", []),
    ("tcp/45.33.32.156", ["45.33.32.156"]),
    # File names and code are not domains.
    ("ran run.sh and main.py, then README.md", []),
    ("class com.example.app started", []),
    ("setup.exe loaded foo.dll", []),
    ("mail from john.doe@evil-mail.com", ["evil-mail.com"]),
    # Credentials are dropped, the address is kept.
    ("GET http://user:secret@evil-host.com/a", ["http://evil-host.com/a"]),
    # Written so that nobody opens them by accident.
    ("hxxps://evil-host[.]com/gate and 45[.]33[.]32[.]156", ["https://evil-host.com/gate", "45.33.32.156"]),
    ("c2 at evil[.]sh", ["evil.sh"]),
    # IPv6, with or without brackets.
    ("from 2001:4860:4860::8888, at 12:34:56", ["2001:4860:4860::8888"]),
    ("[2606:4700:4700::1111]:443", ["2606:4700:4700::1111"]),
    # The path of a URL is case-sensitive.
    ("http://bit.ly/AbC http://bit.ly/aBc", ["http://bit.ly/AbC", "http://bit.ly/aBc"]),
])
def test_text_extraction(text, expected):
    assert _values(text) == expected


def test_skipped_file_names_are_reported():
    assert IOCParser().parse_text("ran run.sh").file_names == ("run.sh",)


@pytest.mark.parametrize("unit", ["a.", "a", "1.", "[.]", ":", "a-", "http://"])
def test_hostile_lines_are_read_in_linear_time(unit):
    started = time.monotonic()
    IOCParser().parse_text(unit * 100_000)
    assert time.monotonic() - started < 5  # the previous pattern needed minutes


def test_private_addresses_are_kept_only_on_request():
    assert _values("from 10.0.0.5") == []
    assert _values("from 10.0.0.5", allow_private=True) == ["10.0.0.5"]


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-8-sig", "utf-8"])
def test_windows_encodings(tmp_path, encoding):
    path = tmp_path / "export.txt"
    path.write_bytes("Blocked 45.33.32.156\r\n".encode(encoding))
    assert [ioc.value for ioc in IOCParser().parse_file(str(path)).iocs] == ["45.33.32.156"]


def test_one_invalid_argument_does_not_discard_the_others():
    rejected = []
    iocs = IOCParser.from_args(ips=["8.8.8.8", "300.1.1.1"], domains=["evil[.]sh"], hashes=None, cves=None,
                               rejected=rejected)
    assert [ioc.value for ioc in iocs] == ["8.8.8.8", "evil.sh"]
    assert [value for value, _reason in rejected] == ["300.1.1.1"]


SYSMON_DATA = {"DestinationIp": "45.33.32.156", "DestinationHostname": "evil-host.com"}


@pytest.mark.parametrize("event", [
    {"EventID": 3, "EventData": SYSMON_DATA},
    {"EventID": 3, **SYSMON_DATA},
    {"Event": {"System": {"EventID": 3}, "EventData": SYSMON_DATA}},                          # evtx_dump
    {"Event": {"System": {"EventID": {"#text": "3"}}, "EventData": {
        "Data": [{"@Name": key, "#text": value} for key, value in SYSMON_DATA.items()]}}},     # python-evtx
    {"Event": {"System": {"EventID": 3}, "EventData": {
        "Data": [{"Name": key, "Value": value} for key, value in SYSMON_DATA.items()]}}},
    {"winlog": {"event_id": "3", "event_data": SYSMON_DATA}},                                  # Winlogbeat
])
def test_sysmon_export_shapes(tmp_path, event):
    path = tmp_path / "sysmon.json"
    for content in (json.dumps(event), json.dumps([event], indent=2)):
        path.write_text(content, encoding="utf-8")
        result = SysmonParser().parse_file(str(path))
        assert [ioc.value for ioc in result.iocs] == ["45.33.32.156", "evil-host.com"]
        assert not result.unrecognised


def test_unrecognised_events_are_reported(tmp_path):
    path = tmp_path / "other.json"
    path.write_text('{"foo": "bar"}\n', encoding="utf-8")
    assert SysmonParser().parse_file(str(path)).unrecognised
    assert SuricataParser().parse_file(str(path)).unrecognised


def _suricata(tmp_path, *events):
    path = tmp_path / "eve.json"
    path.write_text("\n".join(json.dumps(event) for event in events), encoding="utf-8")
    return [ioc.value for ioc in SuricataParser().parse_file(str(path)).iocs]


def test_suricata_requests(tmp_path):
    http = {"event_type": "http", "http": {"hostname": "evil-host.com", "url": "/a", "http_port": 8080}}
    assert "http://evil-host.com:8080/a" in _suricata(tmp_path, http)
    # A proxy logs the whole URL as the target.
    http["http"]["url"] = "http://evil-host.com/a"
    assert _suricata(tmp_path, http) == ["evil-host.com", "http://evil-host.com/a"]
    # A host given as an address is an IP, not a domain.
    http["http"] = {"hostname": "45.33.32.156:8080", "url": "/a"}
    assert _suricata(tmp_path, http) == ["45.33.32.156", "http://45.33.32.156:8080/a"]


def test_suricata_dns_v3_and_odd_types(tmp_path):
    events = (
        {"event_type": ["odd"], "src_ip": 5},
        {"event_type": "dns", "dns": {"queries": [{"rrname": "evil-host.com"}, 7], "answers": "none"}},
        {"event_type": "tls", "tls": {"sni": ["x"]}},
        {"event_type": "alert", "dest_ip": "45.33.32.156"},
    )
    assert _suricata(tmp_path, *events) == ["evil-host.com", "45.33.32.156"]


def test_zeek_proxy_request(tmp_path):
    path = tmp_path / "http.log"
    path.write_text("#separator \\x09\n#fields\thost\turi\n45.33.32.156\thttp://evil-host.com/a\n", encoding="utf-8")
    assert [ioc.value for ioc in ZeekParser().parse_file(str(path)).iocs] == ["45.33.32.156", "http://evil-host.com/a"]


def test_line_limit_is_reported(tmp_path):
    path = tmp_path / "log.jsonl"
    path.write_text('{"ip": "45.33.32.156"}\n' * 3, encoding="utf-8")
    assert JSONLParser(max_lines=2).parse_file(str(path)).truncated
    assert not JSONLParser(max_lines=3).parse_file(str(path)).truncated
