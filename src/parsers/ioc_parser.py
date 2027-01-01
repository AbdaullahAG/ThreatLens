"""
IOC Parser — extracts IPs, domains, URLs, hashes, and CVEs
from raw text / log files using regular expressions.
"""

from __future__ import annotations

import re
import ipaddress
from pathlib import Path
import os
import stat
from typing import NamedTuple

import idna

from src.models import IOC, IOCType
from src.utils.security import IOCValidationError, validate_ioc
from src.utils.tlds import TLDS


# ---------------------------------------------------------------------------
# Patterns
#
# Log text is written by strangers, so each pattern matches a run of allowed
# characters in linear time; the run is then checked in code.
# ---------------------------------------------------------------------------

_RE_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_RE_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:.]{4,}(?![\w:])")
_RE_HOST = re.compile(r"[\w.-]{4,}")
_RE_URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_RE_HASH = re.compile(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_RE_PRODUCT = re.compile(r"([A-Za-z][\w+-]{0,63})/$")  # "Chrome/" before "124.0.0.0"
_NETWORK_WORDS = {"tcp", "udp", "icmp", "ip", "ipv4", "host", "src", "dst", "source", "dest", "destination"}

# Analysts write indicators so that nobody opens them by accident.
_RE_DEFANGED_DOT = re.compile(r"\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))\s?", re.IGNORECASE)
_RE_DEFANGED_SCHEME = re.compile(r"\bh(?:xx|XX|tt|TT)p(s?)(?:\[:\]//|\[://\]|://)", re.IGNORECASE)
_RE_DEFANGED_RUN = re.compile(r"[\w.\[\](){}-]{4,}")

_DOMAIN_BLACKLIST = {"localhost", "example.com", "test.com", "invalid"}

# Endings that are both a country or generic domain and a common file type.
_FILE_LIKE_TLDS = {"py", "sh", "md", "so", "rs", "pl", "ps", "pm", "zip", "mov", "cc"}


def refang(text: str) -> str:
    """Turn "hxxps://evil[.]com" back into "https://evil.com"."""
    text = _RE_DEFANGED_SCHEME.sub(lambda match: f"http{match[1].lower()}://", text)
    return _RE_DEFANGED_DOT.sub(".", text)


def _is_public_ip(ip_str: str) -> bool:
    try:
        address = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def _is_known_tld(label: str) -> bool:
    if label.isascii():
        return label.lower() in TLDS
    try:
        return idna.encode(label, uts46=True).decode("ascii").lower() in TLDS
    except idna.IDNAError:
        return False


def decode_log(data: bytes) -> str:
    """Decode a log as UTF-8, or as UTF-16 when it is marked or looks like it."""
    if data.startswith(b"\x1f\x8b"):
        raise ValueError("Log file is compressed; unpack it first")
    return data.decode(text_encoding(data), errors="replace")


def text_encoding(start: bytes) -> str:
    """Encoding of a file, judged by its first bytes (Windows tools write UTF-16)."""
    if start.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if len(start) >= 4 and start[1:4:2] == b"\0\0" and start[0] and start[2]:
        return "utf-16-le"
    return "utf-8-sig"


# ---------------------------------------------------------------------------
# Parser class
# ---------------------------------------------------------------------------

class ParseResult(NamedTuple):
    iocs: list[IOC]
    ignored_ips: list[str]
    stats: dict[str, int]
    truncated: bool = False
    file_names: tuple[str, ...] = ()  # skipped because they look like files, e.g. "run.sh"


class IOCParser:
    """
    Parses a string (log content) and extracts all IOC types.
    Can also read directly from a file path.
    """

    def __init__(
        self, max_file_bytes: int = 10 * 1024 * 1024, max_iocs: int = 1_000, allow_private: bool = False
    ):
        self.max_file_bytes = max_file_bytes
        self.allow_private = allow_private
        self.max_iocs = max_iocs

    def parse_file(self, path: str) -> ParseResult:
        """Read a file and parse its contents."""
        if not isinstance(path, str) or not path or len(path) > 4096 or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
            raise ValueError("Log file path is invalid")
        file_path = Path(path)
        try:
            with file_path.open("rb") as handle:
                file_stat = os.fstat(handle.fileno())
                if not stat.S_ISREG(file_stat.st_mode):
                    raise ValueError("Log input must be a regular file")
                if file_stat.st_size > self.max_file_bytes:
                    raise ValueError("Log file exceeds the configured size limit")
                data = handle.read(self.max_file_bytes + 1)
        except FileNotFoundError:
            raise FileNotFoundError("Log file not found") from None
        if len(data) > self.max_file_bytes:
            raise ValueError("Log file exceeds the configured size limit")
        return self.parse_text(decode_log(data))

    def parse_text(self, text: str) -> ParseResult:
        """Extract all IOCs from a raw text string."""
        if not isinstance(text, str) or len(text) > self.max_file_bytes:
            raise ValueError("Log text exceeds the configured size limit")
        iocs: list[IOC] = []
        ignored_ips: list[str] = []
        ignored_ip_set: set[str] = set()
        ignored_ip_count = 0
        seen: set[str] = set()
        truncated = False

        def add(value: str, ioc_type: IOCType) -> bool:
            """Add a value; False if it is not a valid IOC of this type."""
            nonlocal truncated
            if len(iocs) >= self.max_iocs:
                truncated = True
                return True
            try:
                value = validate_ioc(value, ioc_type, allow_private=self.allow_private)
            except IOCValidationError:
                return False
            key = f"{ioc_type}:{value}"
            if key not in seen:
                seen.add(key)
                iocs.append(IOC(value=value, ioc_type=ioc_type))
            return True

        def add_ip(value: str) -> None:
            nonlocal ignored_ip_count
            if self.allow_private or _is_public_ip(value):
                add(value, IOCType.IP)
                return
            ignored_ip_count += 1
            if value not in ignored_ip_set and len(ignored_ips) < self.max_iocs:
                ignored_ips.append(value)
                ignored_ip_set.add(value)

        # Names written as "evil[.]sh" are indicators, never file names.
        defanged = {
            refang(run).strip("[](){}.-").lower()
            for run in _RE_DEFANGED_RUN.findall(text) if _RE_DEFANGED_DOT.search(run)
        }
        text = refang(text)

        # --- Extract URLs first (before domains consume them) ---
        for match in _RE_URL.finditer(text):
            url = match.group().rstrip(".,;)\"'،؛؟")
            if "[" not in url:
                url = url.rstrip("]")
            if add(url, IOCType.URL):
                continue
            # Credentials are not kept, but the address still matters.
            scheme, _, rest = url.partition("://")
            authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
            if "@" in authority:
                add(f"{scheme}://{rest[authority.rindex('@') + 1:]}", IOCType.URL)

        # --- Extract IPs ---
        for match in _RE_IPV4.finditer(text):
            product = _RE_PRODUCT.search(text, max(0, match.start() - 65), match.start())
            if product and product[1].lower() not in _NETWORK_WORDS:
                continue  # a version number, as in "Chrome/124.0.0.0"
            if all(int(part) <= 255 for part in match.group().split(".")):
                add_ip(match.group())
        for raw_ip in _RE_IPV6.findall(text):
            candidate = raw_ip.rstrip(".:") if not raw_ip.endswith("::") else raw_ip
            if candidate.count(":") >= 2 and candidate[0] in "23fF":
                try:
                    ipaddress.IPv6Address(candidate)
                except ValueError:
                    continue
                add_ip(candidate)

        # --- Extract Domains (skip those inside already-found URLs) ---
        clean_text = _RE_URL.sub(" ", text)
        file_names: list[str] = []
        for match in _RE_HOST.finditer(clean_text):
            domain = match.group().strip("._-").lower()
            labels = domain.split(".")
            if (
                len(labels) < 2 or len(domain) > 253 or domain in _DOMAIN_BLACKLIST
                or clean_text[match.end():match.end() + 1] == "@"  # the name part of an e-mail address
                or not _is_known_tld(labels[-1])
            ):
                continue
            if domain not in defanged:
                if len(labels) == 2 and labels[-1] in _FILE_LIKE_TLDS:
                    if domain not in file_names and len(file_names) < 100:
                        file_names.append(domain)
                    continue
                if len(labels) > 2 and labels[0] in {"com", "org", "net"} and labels[-1] not in {"com", "org", "net"}:
                    continue  # a package name such as "com.example.app"
            add(domain, IOCType.DOMAIN)

        # --- Extract Hashes ---
        for h in _RE_HASH.findall(text):
            add(h.lower(), IOCType.HASH)

        # --- Extract CVEs ---
        for cve in _RE_CVE.findall(text):
            add(cve.upper(), IOCType.CVE)

        stats = {
            "ip": sum(1 for x in iocs if x.ioc_type == IOCType.IP),
            "domain": sum(1 for x in iocs if x.ioc_type == IOCType.DOMAIN),
            "url": sum(1 for x in iocs if x.ioc_type == IOCType.URL),
            "hash": sum(1 for x in iocs if x.ioc_type == IOCType.HASH),
            "cve": sum(1 for x in iocs if x.ioc_type == IOCType.CVE),
            "ignored_private_ips": ignored_ip_count,
        }

        return ParseResult(iocs=iocs, ignored_ips=ignored_ips, stats=stats, truncated=truncated,
                           file_names=tuple(file_names))

    @staticmethod
    def from_args(
        ips: list[str] | None = None,
        domains: list[str] | None = None,
        hashes: list[str] | None = None,
        cves: list[str] | None = None,
        allow_private: bool = False,
        max_iocs: int = 10_000,
        rejected: list[tuple[str, str]] | None = None,
    ) -> list[IOC]:
        """Build IOC list from explicit CLI arguments.

        An invalid value raises, unless ``rejected`` is given: it then
        collects (value, reason) and the other values are kept.
        """
        if isinstance(max_iocs, bool) or not isinstance(max_iocs, int) or max_iocs < 1:
            raise ValueError("max_iocs must be a positive integer")
        result: list[IOC] = []
        seen: set[str] = set()

        def add_values(values: list[str] | None, ioc_type: IOCType, *, url_aware: bool = False) -> bool:
            for value in values or []:
                if len(result) >= max_iocs:
                    return False
                if not isinstance(value, str):
                    raise IOCValidationError("IOC must be a text value")
                value = refang(value)
                actual_type = ioc_type
                if url_aware and value.strip().lower().startswith(("http://", "https://")):
                    actual_type = IOCType.URL
                try:
                    canonical = validate_ioc(value, actual_type, allow_private=allow_private)
                except IOCValidationError as exc:
                    if rejected is None:
                        raise
                    rejected.append((value, str(exc)))
                    continue
                key = f"{actual_type.value}:{canonical}"
                if key in seen:
                    continue
                seen.add(key)
                result.append(IOC(value=canonical, ioc_type=actual_type))
            return True

        if not add_values(ips, IOCType.IP):
            return result
        if not add_values(domains, IOCType.DOMAIN, url_aware=True):
            return result
        if not add_values(hashes, IOCType.HASH):
            return result
        add_values(cves, IOCType.CVE)
        return result
