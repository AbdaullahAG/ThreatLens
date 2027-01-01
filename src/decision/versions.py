"""
Version comparison — is the version in the inventory one that NVD lists?

Every answer is ``True`` (affected), ``False`` (not affected) or ``None``
(cannot be said). ``None`` is returned whenever the two texts could mean
different things, because both wrong answers are costly: "affected" can take
a healthy server offline, and "not affected" can leave a vulnerable one alone.

Affected versions are kept as short rules, readable in reports:

    "*"                 every version
    "-"                 NVD does not say which version
    "=2.4.49"           exactly this version
    "=2016 sp2"         this version with this update
    ">=7.0.0 <7.0.14"   a range (also ">" and "<=")
"""

from __future__ import annotations

import re
from typing import Iterable, Optional

ANY_VERSION, UNSTATED_VERSION = "*", "-"

# 9, 2.14.1, 8.9p1, 1.0.2zd, 13.1-49.13, 15.2(4)M3, 2.0-rc1, and log4j-core-2.14.1.jar
_VERSION_RE = re.compile(r"(?<![\w.(])v?(\d[\w.]*(?:\([\w.]+\)[\w.]*)?(?:[-+~]\w[\w.]*)*)", re.IGNORECASE)
_SERVICE_PACK_RE = re.compile(r"\b(?:sp|service pack)\s?(\d+)\b", re.IGNORECASE)
# A later update may hold the fix, and NVD rarely lists these.
_CUMULATIVE_UPDATE_RE = re.compile(r"\b(?:cu|cumulative update|gdr|kb)\s?\d*\b", re.IGNORECASE)
# Words after a version that describe the release, not another product.
_NOTATION_RE = re.compile(
    r"\b(?:(?:sp|service pack|cu|cumulative update|kb)\s?\d+|gdr|rtm|x64|x86|(?:32|64)[ -]?bit)\b", re.IGNORECASE
)
_EDITION_RE = re.compile(r"\b(20\d\d(?:\s+r2)?)[\s(]+(?:datacenter|developer|express|web)\b", re.IGNORECASE)
_PARTS_RE = re.compile(r"(\d+(?:[.\-]\d+)*)(.*)", re.DOTALL)
_PATCH_LETTERS_RE = re.compile(r"[a-z]{1,2}")
_PORTABLE_RE = re.compile(r"p\d+")  # "8.9p1" is the portable release of OpenSSH 8.9

# SQL Server is known by its year, but reports its internal version.
_SQL_SERVER_YEARS = {"10.50": "2008", "10.0": "2008", "11.0": "2012", "12.0": "2014", "13.0": "2016",
                     "14.0": "2017", "15.0": "2019", "16.0": "2022", "17.0": "2025"}
_JAVA = {"jdk", "jre", "openjdk"}
# NVD writes "11.0" for these where it means any 11.x.
_DISTRIBUTIONS = {"almalinux", "centos", "debian", "enterprise", "fedora", "leap", "rocky", "suse", "ubuntu"}


def _parse(version: str) -> Optional[tuple[tuple[int, ...], str]]:
    """Split "1.0.2zd" into (1, 0, 2) and "zd"."""
    found = _PARTS_RE.fullmatch(version.strip().lower().removeprefix("v"))
    if not found:
        return None
    numbers = tuple(int(part[:12]) for part in re.split(r"[.\-]", found[1]))
    suffix = found[2].strip(" .-_+~")
    return numbers, "" if suffix in {"x", "x.x"} else suffix


def _is_year(numbers: tuple[int, ...]) -> bool:
    return 1990 <= numbers[0] < 2100


def _order(stated: str, bound: str) -> Optional[str]:
    """Place ``stated`` against ``bound``.

    Returns "<", "=", ">", "+" (a longer form of the bound: 2.14.1 for 2.14),
    ">=" (9 against 9.0.0: some 9.x, so not below it) or None.
    """
    ours, theirs = _parse(stated), _parse(bound)
    if ours is None or theirs is None or _is_year(ours[0]) != _is_year(theirs[0]):
        return None  # "2019" and "15.0" count in different ways
    (numbers, suffix), (limit, limit_suffix) = ours, theirs
    for mine, other in zip(numbers, limit):
        if mine != other:
            return "<" if mine < other else ">"
    if len(numbers) < len(limit):
        return ">=" if not suffix and not limit_suffix and not any(limit[len(numbers):]) else None
    if any(numbers[len(limit):]):
        return None if limit_suffix else "+"
    if suffix == limit_suffix or (not limit_suffix and _PORTABLE_RE.fullmatch(suffix)):
        return "="
    if _PATCH_LETTERS_RE.fullmatch(suffix) and (not limit_suffix or _PATCH_LETTERS_RE.fullmatch(limit_suffix)):
        return "<" if (len(suffix), suffix) < (len(limit_suffix), limit_suffix) else ">"
    return None  # release candidates, builds, or a patch letter left out


_ANSWERS = {  # operator -> what each order means; anything else is None
    ">=": {"<": False, "=": True, ">": True, "+": True, ">=": True},
    ">": {"<": False, "=": False, ">": True, "+": True},
    "<": {"<": True, "=": False, ">": False, "+": False, ">=": False},
    "<=": {"<": True, "=": True, ">": False},
    "=": {"<": False, "=": True, ">": False},
}


def _satisfies(stated: str, rule: str, service_pack: str = "", whole_release: bool = False) -> Optional[bool]:
    """Apply one rule. With ``whole_release``, "=11.0" stands for every 11.x."""
    if rule == ANY_VERSION:
        return True
    if rule == UNSTATED_VERSION or not stated:
        return None
    if rule.startswith("="):
        version, _, update = rule[1:].partition(" ")
        if whole_release and re.fullmatch(r"\d+\.0", version) and _order(stated, version[:-2]) in {"=", "+"}:
            return True if _order(stated, version) == "=" and not update else None
        answer = _ANSWERS["="].get(_order(stated, version) or "")
        if answer and update:
            return True if update == service_pack else None
        return answer
    answers = []
    for bound in rule.split():
        operator, version = re.fullmatch(r"([<>]=?)(.+)", bound).groups()
        answers.append(_ANSWERS[operator].get(_order(stated, version) or ""))
    return False if False in answers else None if None in answers else True


def stated_version(text: str, explained: Iterable[str] = ()) -> str:
    """The one version in an inventory text, or "" when there is none or several.

    ``explained`` are numbers that belong to the product's name, such as the
    2019 of "Windows Server 2019".
    """
    known = set(explained)
    found = {
        re.sub(r"\.[jw]ar$", "", version.strip(".-").lower()) for version in _VERSION_RE.findall(without_notation(text))
        if not set(re.split(r"[.\-]", version.lower())) <= known  # "7-zip", or the 2019 of a name
    }
    found = {version for version in found if _parse(version)}
    return found.pop() if len(found) == 1 else ""


def check_version(text: str, product: str, rules: list[str], explained: Iterable[str] = ()) -> tuple[Optional[bool], str]:
    """Compare an inventory text with the rules of a matched product.

    Returns whether the stated version is affected, and that version.
    """
    words = set(product.split())
    stated = stated_version(text, explained)
    shown = stated
    if {"sql", "server"} <= words and stated:
        internal = ".".join(stated.split(".")[:2])
        stated = _SQL_SERVER_YEARS.get(internal, stated)
    elif "windows" in words:
        # Only a full build number can be compared with NVD's.
        if re.fullmatch(r"\d{5}(?:\.\d+)?", stated):
            stated = "10.0." + stated
        elif not re.fullmatch(r"(?:10\.0|6\.[0-3])\.\d{4,5}(?:\.\d+)?", stated):
            stated = ""
    elif words & _JAVA and stated:
        # "8u301" and "1.8.0_301": only a different major release is certain.
        majors = {_java_major(rule) for rule in rules}
        different = None not in majors and _java_major("=" + stated) not in majors
        return (False if different else True if ANY_VERSION in rules else None), shown

    pack = _SERVICE_PACK_RE.search(text)
    if pack and shown:
        shown += f" sp{pack[1]}"
    answers = [_satisfies(stated, rule, f"sp{pack[1]}" if pack else "", bool(words & _DISTRIBUTIONS)) for rule in rules]
    answer = True if True in answers else None if None in answers or not answers else False
    if answer and ANY_VERSION not in rules and _CUMULATIVE_UPDATE_RE.search(text):
        answer = None
    return answer, shown


def _java_major(rule: str) -> Optional[str]:
    found = re.fullmatch(r"=(?:1\.)?(\d+)(?!\d).*", rule)
    return found[1] if found else None


def without_notation(text: str) -> str:
    """The text without service packs, editions and the like: "SQL Server 2016 SP2 (x64)"."""
    return _EDITION_RE.sub(r"\1", re.sub(r"\s+", " ", _NOTATION_RE.sub(" ", text)))


def without_versions(text: str) -> str:
    return _VERSION_RE.sub(" ", text)


def version_letters(text: str) -> set[str]:
    """Parts of a version that are not plain numbers, such as the "1k" of 1.1.1k."""
    return {
        part for version in _VERSION_RE.findall(text) if "." in version
        for part in re.split(r"[^a-z0-9]+", version.lower()) if re.fullmatch(r"\d+(?!h\d)[a-z]+\d*", part)
    }


def describe_rules(rules: list[str], stated: str = "", limit: int = 4) -> str:
    """Rules as text for a report: those closest to the stated version, if any are close."""
    matching = [rule for rule in rules if _satisfies(stated, rule)] if stated else []
    major = re.match(r"\d+", stated)
    near = [rule for rule in rules if major and re.search(rf"[<>=]{major[0]}(?!\d)", rule)]
    rules = matching or near or rules
    texts = [
        "every version" if rule == ANY_VERSION else "versions not stated" if rule == UNSTATED_VERSION
        else rule.removeprefix("=") for rule in rules
    ]
    more = f", +{len(texts) - limit} more" if len(texts) > limit else ""
    return ", ".join(texts[:limit]) + more
