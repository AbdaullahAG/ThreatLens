"""
Vulnerability–Asset Correlation — links a CVE's NVD-reported affected
products to the local asset inventory, producing the ``AssetContext``
consumed by ``src.decision.cve_decision``.

How a product is compared
-------------------------
Every asset's free-text ``product`` value is compared with each affected
vendor/product pair and lands in one of four groups:

* **matched** — the asset text names the affected product, and nothing in it
  points to a different vendor ("Apache Log4j Core" / ``apache:log4j``).
* **possible** — the text is less specific than NVD ("Siemens Desigo" /
  ``siemens:desigo_cc_advanced_reports``), names only the vendor ("F5"), or
  names the product with other, unexplained words ("IBM HTTP Server" /
  ``apache:http_server``). An analyst has to check these.
* **related** — the vendor or the product family agrees but the product name
  does not. It may be another product ("Apache HTTP Server" / ``apache:log4j``,
  "Cisco IOS XE" / ``cisco:ios``), the same one under its commercial name
  ("Oracle Java SE" / ``oracle:jre``), or one that ships the affected component
  ("Spring Boot" / ``vmware:spring_framework``). This never escalates a
  decision, but it does rule out "Not affected".
* **no match** — nothing in common, or only generic words such as "server".

Names written differently are still recognized: joined or split words
("BIGIP", "Postgre SQL"), common abbreviations, and one-letter typos
("Ngnix"). A typo is never enough to confirm a match. An inventory value may
also be a CPE name (``cpe:2.3:a:apache:log4j:2.14.1``). An equal CPE name is a
match; one that differs only in vendor, release or part has to be checked.

A matched product is then compared by version (``src.decision.versions``) with
the versions NVD lists. An asset whose version is not among them is ruled out.
One without a comparable version has to be checked and is never called
affected. Linux distributions fix packages without changing the upstream
version, so an old package version on such an asset has to be checked too.

An asset also counts as **related** when its text implies the affected product
without naming it: a Linux distribution ships OpenSSH, Exchange runs on
Windows, and "FortiGate" runs FortiOS. A release rules an asset out only when
both sides state it the same way: "Windows Server 2019" is not
``windows_server_2016``, but "SQL Server 15.0" may be ``sql_server_2019``.

Bundled components
------------------
An application's name does not reveal the libraries inside it. When a CVE is
about a component that is commonly bundled (Log4j, OpenSSL, ...) or that NVD
lists for many vendors, every asset without a ``components`` value counts as
"not checked" instead of "not affected".

Limits
------
* Versions are only as good as the inventory and NVD. Backported fixes,
  hotfixes and mitigations are not visible in a version number.
* An asset that runs more software than its ``product`` and ``components``
  fields list can still be exposed. The list of commonly bundled components
  is not exhaustive.
* Missing data is never reported as absence. Assets without a usable
  ``product`` value, an incomplete product list from NVD, or no inventory at
  all are passed on as "unknown", so the decision layer cannot turn them into
  "Not affected".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Iterable, Optional
from urllib.parse import unquote

from src.decision.cve_decision import AssetContext
from src.decision.versions import (
    check_version, describe_rules, stated_version, version_letters, without_notation, without_versions,
)
from src.models import AFFECTED_PRODUCTS_DISPLAY_LIMIT, EnrichmentResult

# Words that say nothing about which product an asset runs.
_GENERIC_TOKENS = {
    "a", "an", "and", "app", "application", "client", "community", "core", "edition",
    "enterprise", "for", "free", "lts", "of", "open", "platform", "pro", "professional",
    "server", "service", "software", "source", "standard", "suite", "system", "the",
    "version", "jar", "corp", "corporation", "inc", "ltd", "llc", "gmbh",
}
# CPE suffixes that describe the packaging rather than the product.
_CPE_NOISE_TOKENS = {"firmware"}

# Common inventory spellings that share no word with the CPE product name.
_ALIASES = {
    "7zip": ("7", "zip"),
    "adc": ("application", "delivery", "controller"),
    "asa": ("adaptive", "security", "appliance"),
    "httpd": ("http", "server"),
    "iis": ("internet", "information", "services"),
    "k8s": ("kubernetes",),
    "m365": ("microsoft", "365"),
    "mongo": ("mongodb",),
    "mssql": ("sql", "server"),
    "o365": ("office", "365"),
    "pgsql": ("postgresql",),
    "postgres": ("postgresql",),
    "vcsa": ("vcenter", "server"),
    "win": ("windows",),
    "winsrv": ("windows", "server"),
    "ms": ("microsoft",),
    "msedge": ("microsoft", "edge"),
    # Product names that imply a vendor whose CPE products are named differently.
    "fortigate": ("fortigate", "fortinet"),
    "java": ("java", "oracle"),
    "rhel": ("redhat", "enterprise", "linux"),
}

# Words that turn a product name into the name of a separate product.
_SEPARATE_PRODUCTS = {
    "ios": {"xe", "xr"},   # Cisco IOS / IOS XE / IOS XR
    "studio": {"code"},    # Visual Studio / Visual Studio Code
}
# First words too common to suggest that two products belong together.
_COMMON_FIRST_WORDS = {
    "advanced", "cloud", "data", "http", "internet", "management", "manager", "micro", "mobile",
    "network", "remote", "secure", "security", "smart", "sql", "web",
}
# Words that describe what a machine is for, not what it runs.
_ROLE_WORDS = {
    "ap", "api", "appliance", "backend", "backup", "box", "camera", "crm", "custom", "database", "db", "desktop",
    "dev", "development", "device", "dhcp", "dns", "email", "erp", "external", "file", "firewall", "frontend",
    "gateway", "hardware", "host", "house", "in", "internal", "iot", "laptop", "legacy", "linux", "load",
    "balancer", "machine", "mail", "monitoring", "nas", "network", "physical", "print", "printer", "prod",
    "production", "proxy", "router", "san", "site", "staging", "storage", "switch", "test", "unix", "virtual",
    "vm", "vpn", "web", "website", "wifi", "wireless", "workstation",
}
# Product names that are everyday words: without the vendor they prove nothing.
_PLAIN_WORDS = {
    "access", "air", "analytics", "backup", "bridge", "cloud", "commerce", "connect", "console", "control",
    "designer", "director", "flow", "framework", "gateway", "horizon", "insight", "manager", "messenger",
    "mobile", "monitor", "orchestrator", "portal", "reader", "reporting", "runtime", "scanner", "security",
    "spark", "studio", "workspace", "workstation",
}
# Words around a version number that do not name another product.
_VERSION_WORDS = {"build", "cu", "firmware", "fw", "patch", "r2", "release", "rev", "sp", "update", "v", "ver", "x64", "x86"}
# Jenkins plugins are named after the product they connect to ("jenkins:git").
_PLUGIN_VENDORS = {"jenkins"}

# Names of library packages that differ from the product's own name.
_PACKAGE_NAMES = {
    "libc": "glibc", "libcrypto": "openssl", "liblzma": "xz", "libssl": "openssl", "libz": "zlib", "zlib1g": "zlib",
    "golang": "go",
}

# Inventory shorthand, spelled out before comparing.
_SHORTHAND = (
    (re.compile(r"\b(?:ms|win|w)[ -]?2k(\d{1,2})\b"), lambda m: f"windows server 20{int(m[1]):02d}"),
    (re.compile(r"\bws[ -]?(20\d\d)\b"), r"windows server \1"),
    (re.compile(r"\bwin(?:dows)?[ -]?(xp|7|8|10|11|20\d\d)\b"), r"windows \1"),
)

# Software that comes with an operating system, as joined CPE product names.
_LINUX_BASE = frozenset("""
    bash bind busybox coreutils cups curl dbus dnsmasq git glibc gnupg gnutls grub2 krb5 libarchive libcurl
    libexpat liblzma libssh libtiff libwebp libxml2 linuxkernel ncurses networkmanager openldap openssh openssl
    pam perl polkit python rsync rsyslog samba shadow sqlite sudo systemd tar utillinux vim wget xz zlib
""".split())
# Software that distributions package, and fix without changing its version.
_LINUX_PACKAGES = _LINUX_BASE | frozenset("""
    bind9 containerd docker dovecot exim haproxy httpserver mariadb memcached mysql mysqlserver nginx nodejs
    php postfix postgresql proftpd redis ruby runc squid tomcat vsftpd
""".split())
_LINUX_ONLY = frozenset({"bash", "glibc", "linuxkernel", "polkit", "sudo", "systemd"})
_WINDOWS_BASE = frozenset("""
    activedirectory defender directx edge edgechromium hyperv internetexplorer internetinformationserver
    internetinformationservices malwareprotectionengine netframework powershell remotedesktop
    remotedesktopconnection servermessageblock windowsdefender windowsmediaplayer xmlcoreservices
""".split())
# Text in an inventory -> what it implies: "vendor:product", "vendor:*", or
# one of the two sets above. The product may be a prefix ending in "*".
_WINDOWS_ONLY = ("microsoft:windows*", _WINDOWS_BASE)
_IMPLIED = tuple((re.compile(rf"(?<![a-z0-9])(?:{pattern})(?![a-z])"), implied) for pattern, implied in (
    (r"ubuntu|debian|centos|rocky|alma(?:linux)?|fedora|rhel|red ?hat|suse|sles|opensuse|kali|mint|arch linux"
     r"|amazon linux|oracle linux|proxmox|raspbian|alpine|linux|unix", ("linux:linuxkernel", _LINUX_BASE)),
    (r"windows|win|active directory|domain controller|wsus|rdp|remote desktop|hyper v|exchange|owa|share ?point|"
     r"sql server|mssql|iis|sccm|mecm|visual studio|dynamics|biztalk|skype for business", _WINDOWS_ONLY),
    (r"active directory|domain controller", ("microsoft:activedirectory*",)),
    (r"owa|moss", ("microsoft:exchange*",)),
    (r"sccm|mecm|configmgr", ("microsoft:configurationmanager*", "microsoft:systemcenter*")),
    (r"outlook|excel|word|powerpoint|visio|office|365", ("microsoft:office*", "microsoft:365*", "microsoft:outlook*",
     "microsoft:excel*", "microsoft:word*", "microsoft:powerpoint*", "microsoft:visio*")),
    (r"net|dotnet|asp net", ("microsoft:net", "microsoft:netframework", "microsoft:netcore", "microsoft:aspnet*")),
    (r"edge|electron|brave|opera|vivaldi|chromium|chrome", ("google:chrome", "chromium:*", "microsoft:edge*")),
    (r"open ?jdk|temurin|corretto|zulu|adoptium|java|jdk|jre", ("oracle:jdk", "oracle:jre", "oracle:openjdk",
     "oracle:java*", "oracle:graalvm*")),
    (r"maria ?db|percona", ("oracle:mysql*", "mysql:*")),
    (r"mysqld?", ("oracle:mysql*", "mariadb:*")),
    (r"sshd|ssh", ("openbsd:openssh",)),
    (r"smbd?|cifs", ("samba:samba", "microsoft:servermessageblock")),
    (r"named", ("isc:bind",)),
    (r"xampp|wamp|lamp", ("php:php", "apache:httpserver", "oracle:mysql*", "mariadb:mariadb")),
    (r"wordpress|drupal|joomla|magento|moodle|nextcloud|laravel", ("php:php",)),
    (r"v ?sphere", ("vmware:esxi", "vmware:vcenter*", "vmware:vsphere*")),
    (r"forti[a-z]*|fgt", ("fortinet:*",)),
    (r"pa \d{3,4}|global ?protect|palo ?alto|prisma access", ("paloaltonetworks:*",)),
    (r"catalyst|nexus|isr|asr|meraki|webex|any ?connect|firepower|asa", ("cisco:*",)),
    (r"pulse(?: connect)? secure|mobile ?iron|connect secure", ("ivanti:*", "pulsesecure:*", "mobileiron:*")),
    (r"ltm|gtm|big ?ip", ("f5:bigip*",)),
    (r"net ?scaler|citrix (?:adc|gateway)", ("citrix:netscaler*", "citrix:applicationdelivery*", "citrix:gateway*",
                                             "netscaler:*")),
))
# Version-like words: "2019", "23h2", and the "r2" of "Server 2012 R2".
_RELEASE_RE = re.compile(r"\d+(?:h\d)?|r2")
_YEAR_RE = re.compile(r"(?:19[89]|20[0-4])\d")
_HALF_YEAR_RE = re.compile(r"\d\dh\d")
_SHORT_NUMBER_RE = re.compile(r"\d{1,2}")

# Cell values that say "we do not know" rather than naming a product.
_PLACEHOLDERS = {
    "", "n a", "na", "nil", "none", "not available", "null", "other", "tbd", "todo",
    "unknown", "various",
}

# Components that many applications ship inside them, as joined CPE names.
_BUNDLED_COMPONENTS = frozenset("""
    activemq axios bouncycastle bouncycastlejava busybox bzip2 cairo chromium commonsbeanutils
    commonscollections commonscompress commonsconfiguration commonsfileupload commonsio
    commonstext curl cxf dom4j expat fastjson ffmpeg freemarker freetype ghostscript glibc
    gnutls go grpc gson guava h2 harfbuzz hibernateorm httpclient icu imagemagick jackson
    jacksondatabind jettison jetty jinja jinja2 jquery jqueryui jsonsmart krb5 libarchive
    libcurl libexpat libjpegturbo libpng libssh libssh2 libtiff libvpx libwebp libxml2 libxslt
    lodash log4j log4net logback lz4 mbedtls minimist momentjs netty nettyproject networksecurityservices
    newtonsoftjson nghttp2 openjpeg openssl pcre pcre2 pillow poi protobuf protocolbuffers
    pyyaml quartz requests shiro snakeyaml snappy springframework springsecurity sqlite struts
    systeminformation tika tomcat underscore undertow urllib3 velocity webp wolfssl
    bash glib2 jdk jre linuxkernel nodejs openjdk openssh perl php polkit python ruby sudo systemd
    xalanjava xercesc xerces2java xstream xz zlib zstandard
""".split())
# Distributions are listed because they package the software, not bundle it.
_DISTRIBUTORS = frozenset({
    "alpinelinux", "amazon", "canonical", "centos", "debian", "fedoraproject", "gentoo",
    "novell", "opensuse", "redhat", "suse",
})
_BUNDLED_VENDOR_COUNT = 5

_CPE_RE = re.compile(
    r"cpe:(?:2\.3:|/)[aoh*]:((?:\\.|[^:\s\\])+):((?:\\.|[^:\s\\;|])+)(?::((?:\\.|[^:\s\\;|])+))?[^\s;|]*",
    re.IGNORECASE,
)

# From weakest to strongest. _OTHER_RELEASE is a firm "no".
_NO_MATCH, _OTHER_RELEASE, _RELATED, _POSSIBLE, _MATCHED = range(5)


@dataclass(frozen=True)
class _Affected:
    """One affected vendor/product pair, split into comparable words."""
    vendor: frozenset[str]
    vendor_joined: str
    product: frozenset[str]
    product_joined: str
    family: frozenset[str]  # first word of the product name, if distinctive

    @classmethod
    def parse(cls, vendor: str, product: str) -> "_Affected":
        """Split a vendor and product name into words."""
        family = _tokenize("".join(_words(product)[:1]))
        family -= _GENERIC_TOKENS | _COMMON_FIRST_WORDS | _numbers(family)
        return cls(_tokenize(vendor), "".join(_words(vendor)), _tokenize(product), "".join(_words(product)), family)

    @property
    def name(self) -> tuple[str, str]:
        return self.vendor_joined, self.product_joined

    def explains(self, text: str) -> frozenset[str]:
        """The words of a text that belong to this vendor and product, however they are split."""
        joined = _joined_words(text)
        return self.vendor | self.product | set(self.name) | joined.get(self.vendor_joined, frozenset()) | joined.get(
            self.product_joined, frozenset()
        )


def _spell_out(text: str) -> str:
    text = text.lower()
    for pattern, replacement in _SHORTHAND:
        text = pattern.sub(replacement, text)
    return text


def _words(text: str) -> list[str]:
    return [word for word in re.split(r"[^a-z0-9]+", text.lower()) if word]


def _tokenize(text: str) -> frozenset[str]:
    """Split a product name into comparable lowercase words."""
    tokens: set[str] = set()
    for token in _words(text):
        # "log4j2" and "log4j" name the same product; keep short names such
        # as "f5" and release names such as "23h2" untouched.
        stem = re.sub(r"\d+$", "", token)
        if len(stem) >= 3 and not _RELEASE_RE.fullmatch(token):
            token = stem
        tokens.update(_ALIASES.get(token, (token,)))
    return frozenset(tokens)


def _numbers(tokens: Iterable[str]) -> set[str]:
    return {token for token in tokens if _RELEASE_RE.fullmatch(token)}


def _joined_words(text: str) -> dict[str, frozenset[str]]:
    """Map runs of 2-3 adjacent words to their tokens ("redhat" for "Red Hat")."""
    words = _words(text)
    return {
        "".join(words[start:start + size]): _tokenize(" ".join(words[start:start + size]))
        for size in (2, 3)
        for start in range(len(words) - size + 1)
    }


def _is_other_release(product: frozenset[str], asset: frozenset[str]) -> bool:
    """Whether both texts state their release, in the same way, and it differs."""
    wanted, stated = _numbers(product), _numbers(asset)
    if "windows" in product & asset:
        # Clients and servers share version numbers but are never the same.
        years = {number for number in stated if _YEAR_RE.fullmatch(number)}
        if "server" in asset and "server" not in product:
            return True
        if "server" in product and "server" not in asset and not years and stated & {"7", "8", "10", "11"}:
            return "10" not in stated or not any(len(number) == 5 for number in stated)
    if {"10", "0"} <= stated:
        stated -= {"10", "0"}  # an internal version, which Windows 11 shares
    for style in (_YEAR_RE, _HALF_YEAR_RE, _SHORT_NUMBER_RE):
        ours = {number for number in wanted if style.fullmatch(number)}
        theirs = {number for number in stated if style.fullmatch(number)}
        if ours and theirs and not ours & theirs:
            return True
    return False


@lru_cache(maxsize=20_000)
def _implied_products(text: str) -> frozenset:
    """What an inventory text implies without naming it."""
    normalized = " ".join(_words(_spell_out(text)))
    return frozenset(item for pattern, implied in _IMPLIED if pattern.search(normalized) for item in implied)


def _implies(text: str, pairs: Iterable[tuple[str, str]]) -> bool:
    implied = _implied_products(text)
    if not implied:
        return False
    for vendor, product in pairs:
        for item in implied:
            if isinstance(item, frozenset):
                if product in item:
                    return True
                continue
            wanted_vendor, _, wanted = item.partition(":")
            if vendor == wanted_vendor and (
                product.startswith(wanted[:-1]) if wanted.endswith("*") else product == wanted
            ):
                return True
    return False


def _compare(affected: _Affected, asset: frozenset[str], joined: dict[str, frozenset[str]]) -> int:
    """Compare one affected vendor/product pair with one asset's product text."""
    product = (affected.product - _CPE_NOISE_TOKENS) or affected.product
    if len(affected.product_joined) >= 4 and not product <= asset:
        # The same name with other word breaks: "BIGIP", "Postgre SQL".
        if affected.product_joined in asset:
            asset = asset - {affected.product_joined} | product
        elif affected.product_joined in joined:
            asset = asset - joined[affected.product_joined] | product
    # CPE vendors are often written as one word ("redhat", "paloaltonetworks").
    vendor = joined.get(affected.vendor_joined, affected.vendor)
    vendor_named = bool(vendor) and vendor <= asset
    same_family = bool(affected.family) and affected.family <= asset
    unrelated = _RELATED if vendor_named or same_family else _NO_MATCH
    if product and product <= asset:
        unexplained = asset - product - vendor - _GENERIC_TOKENS - _numbers(asset)
        if any(unexplained & _SEPARATE_PRODUCTS.get(word, set()) for word in product):
            return _RELATED
        # A generic name on its own ("server") must be backed by the vendor.
        distinctive = bool(product - _GENERIC_TOKENS - _numbers(product))
        if vendor_named or (distinctive and not unexplained):
            ambiguous = affected.vendor_joined in _PLUGIN_VENDORS or product <= _PLAIN_WORDS | _GENERIC_TOKENS
            return _POSSIBLE if ambiguous and not vendor_named else _MATCHED
        if sum(map(len, product)) <= 3:
            # Too short to stand out next to other words ("iOS" / "Cisco IOS").
            return _RELATED
        return _POSSIBLE if distinctive else unrelated

    remainder = asset - _GENERIC_TOKENS
    if vendor_named:
        remainder -= vendor
    if not _numbers(product):
        # NVD does not split this product by release, so an inventory version
        # number carries no information. Otherwise it must agree
        # ("Windows Server 2019" is not ``windows_server_2016``).
        remainder -= _numbers(remainder)
    if not remainder:
        return _POSSIBLE if vendor_named else _NO_MATCH
    if remainder <= product and remainder - _numbers(remainder):
        return _POSSIBLE
    if _numbers(product) and _numbers(remainder) and (
        remainder - _numbers(remainder) == product - _GENERIC_TOKENS - _numbers(product)
    ):
        return _OTHER_RELEASE if _is_other_release(product, asset) else _POSSIBLE
    return unrelated


def _one_letter_variants(word: str) -> set[str]:
    """The word and every form with one letter removed.

    Two words that share a variant differ by one missing, extra, replaced or
    swapped letter.
    """
    return {word} | {word[:i] + word[i + 1:] for i in range(len(word))}


def _is_placeholder(text: str) -> bool:
    return " ".join(_words(text)) in _PLACEHOLDERS


@dataclass(frozen=True)
class _Match:
    """How one inventory text relates to a CVE's affected products."""
    level: Optional[int]  # None when the text names no product
    affected: Optional[bool] = None  # by version, for a matched product
    version: str = ""
    listed: str = ""  # the versions NVD lists
    linux_package: bool = False

    def rank(self) -> tuple[int, int]:
        """The strongest finding wins; an affected version before an unclear one."""
        return -1 if self.level is None else self.level, {True: 2, None: 1, False: 0}[self.affected]


class _ProductMatcher:
    """Compares inventory product texts with one CVE's affected products."""

    def __init__(
        self, pairs: Iterable[_Affected], common_name: Optional[_Affected] = None,
        versions: Optional[dict[tuple[str, str], list[str]]] = None,
    ):
        self._common_name = common_name
        self._versions = versions or {}
        self._exact: dict[tuple[str, str], _Affected] = {}
        # Only pairs sharing a word (or a one-word spelling) with an asset can
        # match it, so look candidates up instead of scanning.
        self._by_word: dict[str, set[_Affected]] = {}
        self._vendors: set[str] = set()
        for pair in pairs:
            self._exact[pair.name] = pair
            self._vendors.add(pair.vendor_joined)
            for word in pair.vendor | pair.product | {pair.vendor_joined, pair.product_joined}:
                self._by_word.setdefault(word, set()).add(pair)
        self._spellings: Optional[dict[str, str]] = None
        self._matches: dict[str, _Match] = {}

    def match(self, text: str) -> _Match:
        """Return the strongest match of a text that may list several products."""
        if text not in self._matches:
            rest = _CPE_RE.sub(" ", text)
            matches = [self._match_cpe(*_cpe_name(found)) for found in _CPE_RE.finditer(text)]
            matches += map(self._match_part, re.split(r"[;,|]", rest))
            best = max(matches, key=_Match.rank)
            if re.search(r"[;,|]", rest) and not any(match.affected is False for match in matches):
                # A name may itself contain a comma. Which version in the
                # whole text belongs to it is then not clear.
                whole = self._match_part(rest, with_version=False)
                best = whole if whole.rank()[0] > best.rank()[0] else best
            self._matches[text] = best
        return self._matches[text]

    def _match_cpe(self, vendor: str, product: str, version: str) -> _Match:
        """Compare a CPE name. Its vendor may have changed since it was written."""
        pair = self._exact.get(("".join(_words(vendor)), "".join(_words(product))))
        if pair:
            return self._with_version(version, {pair})
        level, _pairs = self._best(f"{vendor} {product} {version if _RELEASE_RE.fullmatch(version) else ''}")
        if level in (_MATCHED, _POSSIBLE):
            return _Match(_POSSIBLE)
        if _implies(product, self._exact):
            return _Match(_RELATED)
        return _Match(level if level == _OTHER_RELEASE else _NO_MATCH)

    def _match_part(self, text: str, with_version: bool = True) -> _Match:
        """Compare the name of one product."""
        text = _spell_out(text)
        tokens = _tokenize(text)
        if _is_placeholder(text) or not tokens - _GENERIC_TOKENS - _numbers(tokens) - _ROLE_WORDS:
            return _Match(None)
        level, pairs = self._best(text)
        if level == _MATCHED:
            return self._with_version(text, pairs) if with_version else _Match(level)
        if level != _NO_MATCH:
            return _Match(level)
        corrected = " ".join(map(self._correct, _words(text)))
        if corrected != " ".join(_words(text)):
            level = min(self._best(corrected)[0], _POSSIBLE)
        if level == _NO_MATCH and (
            self._names_vendor(text) or self._uses_common_name(text) or _implies(text, self._exact)
        ):
            return _Match(_RELATED)
        return _Match(level)

    def _with_version(self, text: str, pairs: set[_Affected]) -> _Match:
        """Compare the version in the text with those NVD lists for the matched products."""
        answers = []
        for pair in pairs:
            named = pair.explains(text)
            other_words = _tokenize(without_versions(without_notation(text))) - named - _GENERIC_TOKENS - _ROLE_WORDS - _VERSION_WORDS
            # With another product in the text, the version may be that one's.
            comparable = "" if other_words else text
            rules = self._versions.get(pair.name, [])
            affected, version = check_version(comparable, " ".join(sorted(pair.product)), rules, named)
            version = version or stated_version(text, named)
            answers.append(_Match(
                _OTHER_RELEASE if affected is False else _MATCHED, affected, version,
                describe_rules(rules, version.partition(" ")[0]), pair.product_joined in _LINUX_PACKAGES,
            ))
        return max(answers, key=_Match.rank)

    def _best(self, text: str) -> tuple[int, set[_Affected]]:
        """Return the best match level and the affected products that reach it."""
        text = without_notation(text)
        # The letters in "1.1.1k" and "8.9p1" are not words of a name.
        tokens, joined = _tokenize(text) - version_letters(text), _joined_words(text)
        candidates: set[_Affected] = set()
        for word in tokens | joined.keys():
            candidates |= self._by_word.get(word, set())
        levels = {pair: _compare(pair, tokens, joined) for pair in candidates}
        best = max(levels.values(), default=_NO_MATCH)
        return best, {pair for pair, level in levels.items() if level == best}

    def _correct(self, word: str) -> str:
        """Replace a package name, or a word one typo away from a word of this CVE."""
        stem = re.sub(r"\d+$", "", word)
        plain = stem.removeprefix("lib")
        for known in (_PACKAGE_NAMES.get(word), _PACKAGE_NAMES.get(stem), plain, "lib" + plain):
            if known and len(known) >= 2 and known != word and known in self._by_word and "lib" in word + known:
                return known
        if _PACKAGE_NAMES.get(word) in self._by_word:
            return _PACKAGE_NAMES[word]
        if len(word) < 5 or not word.isalpha() or word in self._by_word or word in _GENERIC_TOKENS:
            return word
        if self._spellings is None:
            self._spellings = {
                variant: known
                for known in sorted(self._by_word)
                if len(known) >= 5 and known.isalpha() and known not in _GENERIC_TOKENS | _COMMON_FIRST_WORDS
                for variant in _one_letter_variants(known)
            }
        matches = (self._spellings.get(variant) for variant in sorted(_one_letter_variants(word)))
        return next((match for match in matches if match), word)

    def _names_vendor(self, text: str) -> bool:
        """Whether the first word shortens a vendor name ("Zoho" for ``zohocorp``)."""
        first = _words(text)[0]
        if len(first) < 4 or first in _COMMON_FIRST_WORDS | _GENERIC_TOKENS:
            return False
        return any(vendor.startswith(first) for vendor in self._vendors)

    def _uses_common_name(self, text: str) -> bool:
        """Whether the text matches the name CISA uses for the affected product."""
        if self._common_name is None:
            return False
        return _compare(self._common_name, _tokenize(text), _joined_words(text)) >= _RELATED


def _cpe_name(match: re.Match[str]) -> tuple[str, str, str]:
    vendor, product, version = (unquote(re.sub(r"\\(.)", r"\1", part or "")) for part in match.groups())
    return vendor, product, version


def _common_name(result: EnrichmentResult) -> Optional[_Affected]:
    """The product as named by CISA KEV, which often differs from the CPE name."""
    entry = result.sources.get("cisa_kev")
    if not isinstance(entry, dict) or not entry.get("vendor_project") or not entry.get("product"):
        return None
    product = str(entry["product"])
    return None if product.lower().startswith("multiple") else _Affected.parse(str(entry["vendor_project"]), product)


def _is_bundled_component(pairs: set[_Affected]) -> bool:
    """Whether the affected software is commonly shipped inside other products."""
    if any(pair.product_joined in _BUNDLED_COMPONENTS for pair in pairs):
        return True
    return len({pair.vendor_joined for pair in pairs} - _DISTRIBUTORS) >= _BUNDLED_VENDOR_COUNT


def _lists_components(asset: dict) -> bool:
    """Whether the asset's components were filled in; "none" is a valid answer."""
    text = str(asset.get("components") or "")
    return " ".join(_words(text)) == "none" or not _is_placeholder(text)


def _affected_pairs(result: EnrichmentResult) -> tuple[set[_Affected], bool]:
    """Return the affected vendor/product pairs and whether the list is complete."""
    if result.affected_cpe_products:
        pairs = {
            _Affected.parse(vendor, product)
            for vendor, _, product in (entry.partition(":") for entry in result.affected_cpe_products)
        }
        return pairs, not result.affected_products_truncated

    # Results cached by releases before 2.4 only hold the display names,
    # which were cut off at the display limit.
    pairs = set()
    for name in result.affected_products or []:
        vendor, _, product = name.strip().partition(" ")
        pairs.add(_Affected.parse(vendor, product or vendor))
    return pairs, len(result.affected_products or []) < AFFECTED_PRODUCTS_DISPLAY_LIMIT


def _names_only_windows(asset: dict) -> bool:
    """Whether the asset says it runs Windows, which rules out Linux system software."""
    implied = _implied_products(str(asset.get("product") or ""))
    return _WINDOWS_BASE in implied and _LINUX_BASE not in implied


def correlate(result: EnrichmentResult, assets: Iterable[dict], unread_rows: int = 0) -> AssetContext:
    """
    Correlate a CVE enrichment result against a list of asset dicts as
    returned by ``InvestigationStore.list_assets()``. ``unread_rows`` counts
    assets that exist but could not be imported.
    """
    asset_list = list(assets)
    pairs, complete = _affected_pairs(result)
    context = AssetContext(
        has_product_data=bool(pairs and asset_list), inventory_unchecked=bool(asset_list and not pairs),
        product_list_complete=complete, unread_rows=unread_rows,
    )
    if not context.has_product_data:
        return context

    context.bundled_component = _is_bundled_component(pairs)
    linux_only = {pair.product_joined for pair in pairs} <= _LINUX_ONLY
    platforms = [frozenset(_words(name)) for name in result.affected_platforms]
    versions = {
        _Affected.parse(*name.split(":", 1)).name: rules for name, rules in result.affected_versions.items()
    }
    matcher = _ProductMatcher(pairs, _common_name(result), versions)
    groups = {
        _MATCHED: context.unverified_assets, _POSSIBLE: context.possible_assets, _RELATED: context.related_assets,
    }
    for asset in asset_list:
        match = _match_asset(asset, matcher, platforms)
        if match.level != _MATCHED and not _lists_components(asset) and not (linux_only and _names_only_windows(asset)):
            context.components_unknown += 1
        if match.level is None:
            context.unidentified_assets += 1
            continue
        group = (
            context.ruled_out_assets if match.affected is False
            else context.affected_assets if match.affected else groups.get(match.level)
        )
        if group is not None:
            group.append({**asset, "version": match.version or None, "affected_versions": match.listed or None})
    return context


def _match_asset(asset: dict, matcher: _ProductMatcher, platforms: list[frozenset[str]]) -> _Match:
    """Compare everything an asset runs, and keep the strongest finding."""
    product, components = (str(asset.get(name) or "") for name in ("product", "components"))
    match = matcher.match(product)
    component = matcher.match(components)
    if component.level is not None and (component.level >= _RELATED or match.level == _NO_MATCH):
        match = max(match, component, key=_Match.rank)
    if match.affected and match.linux_package and _LINUX_BASE in _implied_products(product):
        match = replace(match, affected=None, listed=f"{match.listed}, but its distribution may have fixed it")
    named = set(_words(f"{product} {components}"))
    if match.rank()[0] < _RELATED and any(platform <= named for platform in platforms):
        return _Match(_RELATED)  # it may have the affected plug-in installed
    return match
