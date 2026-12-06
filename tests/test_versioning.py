"""Maven's and NuGet's version orders (`agent_audit_kit.versioning`).

The Maven cases are the examples Maven's own documentation of version order gives
(maven.apache.org, "Version Order Specification") and `ComparableVersion`'s tests,
plus the shapes OSV's Maven records use (Log4Shell's `2.0-beta9`, Spring's
`.RELEASE`, Guava's `-jre`, Jetty's `.v2023...`). The NuGet cases are NuGet's
documented rules: four numbers, a missing one 0, SemVer 2.0 labels without case.
A wrong order is a false clean, so every pair is checked both ways.
"""

from __future__ import annotations

import pytest

from agent_audit_kit import malicious_feed
from agent_audit_kit.versioning import (
    MAX_VERSION_CHARS,
    MAX_VERSION_TOKENS,
    maven_key,
    maven_order,
    nuget_key,
    nuget_order,
)


def _maven(text: str) -> tuple:
    key = maven_order(text)
    assert key is not None, text
    return key


def _nuget(text: str) -> tuple:
    key = nuget_order(text)
    assert key is not None, text
    return key


MAVEN_ASCENDING = [
    ["1-alpha", "1-beta", "1-milestone", "1-rc", "1-snapshot", "1", "1-sp"],
    ["1", "1.1"],
    ["1-foo2", "1-foo10"],
    ["1.foo", "1-foo", "1-1", "1.1"],
    ["1-a1", "1-b1", "1-m1", "1-rc1", "1"],
    ["2.0-alpha1", "2.0-beta9", "2.0-rc1", "2.0", "2.0.1"],
    ["2.12.1", "2.12.2", "2.13.0", "2.14.1", "2.15.0-rc1", "2.15.0", "2.17.1"],
    ["5.3.17.RELEASE", "5.3.18", "5.3.19"],
    ["31.1-android", "31.1-jre", "32.0.0-android"],
    ["9.4.50.v20221201", "9.4.51.v20230217", "9.4.52"],
    ["1.0.0-RC3", "1.0.0", "1.0.1", "1.1.0", "1.1.1"],
    ["1.9", "1.10"],
    ["1-sp", "1-zzz"],
]

MAVEN_EQUAL = [
    ("1", "1.0", "1.0.0", "1-ga", "1.ga", "1-final", "1.final", "1-release", "1-0", "1."),
    ("1-cr1", "1-rc1", "1-RC1", "1.0-rc-1"),
    ("1-a1", "1-alpha-1", "1-ALPHA1"),
    ("1.0-alpha", "1-alpha"),
    ("5.3.18.RELEASE", "5.3.18"),
    ("1.01", "1.1"),
]


@pytest.mark.parametrize("ascending", MAVEN_ASCENDING, ids=lambda chain: " < ".join(chain))
def test_maven_versions_sort_as_maven_sorts_them(ascending: list[str]) -> None:
    for low, high in zip(ascending, ascending[1:]):
        assert _maven(low) < _maven(high), (low, high)
        assert not _maven(high) < _maven(low), (low, high)
        assert _maven(low) != _maven(high), (low, high)


@pytest.mark.parametrize("same", MAVEN_EQUAL, ids=lambda group: " = ".join(group))
def test_maven_versions_maven_calls_equal_are_equal_and_print_the_same(same: tuple[str, ...]) -> None:
    for other in same[1:]:
        assert _maven(same[0]) == _maven(other), (same[0], other)
        assert maven_key(same[0]) == maven_key(other), (same[0], other)


@pytest.mark.parametrize("version", [
    "1.0", "1-a1", "2.0-beta9", "5.3.18.RELEASE", "1-ga-1", "1-ga.foo", "0", "9.4.51.v20230217",
    "1.2.1.2-jre17", "-1", "1..2", "1--1", "1.0.0-SNAPSHOT",
])
def test_a_maven_key_reads_back_as_the_same_version(version: str) -> None:
    assert maven_order(maven_key(version)) == maven_order(version)


@pytest.mark.parametrize("text", ["", "   ", "< 2.3.1", "${log4j.version}", "&ver;", "[1.0,2.0)", "1.0 beta",
                                  "x" * (MAX_VERSION_CHARS + 1), ".".join(["1"] * (MAX_VERSION_TOKENS + 1))])
def test_text_that_is_not_a_maven_version_has_no_order(text: str) -> None:
    assert maven_order(text) is None


def test_a_maven_version_at_the_bounds_is_read() -> None:
    assert maven_order("1" * MAX_VERSION_CHARS) is not None
    assert maven_order(".".join(["1"] * MAX_VERSION_TOKENS)) is not None


NUGET_ASCENDING = [
    ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
     "1.0.0-rc.1", "1.0.0"],
    ["1.0.0-beta1", "1.0.0-beta10", "1.0.0-beta2"],
    ["3.8.0", "3.8.0.7", "3.8.0.8", "3.8.1-beta", "3.8.1"],
    ["0.12.207.1-preview", "0.13.277.1-preview", "1.0.0", "1.70.0", "1.71.0"],
    ["12.0.3", "13.0.0.1", "13.0.1"],
    ["1.0.0-2", "1.0.0-10", "1.0.0-a"],
]

NUGET_EQUAL = [
    ("1.0", "1.0.0", "1.0.0.0", "1"),
    ("1.0.0-RC1", "1.0.0-rc1"),
    ("1.0.0+build.5", "1.0.0", "1.0.0+other"),
    ("1.0.0-beta.01", "1.0.0-beta.1"),
]


@pytest.mark.parametrize("ascending", NUGET_ASCENDING, ids=lambda chain: " < ".join(chain))
def test_nuget_versions_sort_as_nuget_sorts_them(ascending: list[str]) -> None:
    for low, high in zip(ascending, ascending[1:]):
        assert _nuget(low) < _nuget(high), (low, high)
        assert not _nuget(high) < _nuget(low), (low, high)


@pytest.mark.parametrize("same", NUGET_EQUAL, ids=lambda group: " = ".join(group))
def test_nuget_versions_nuget_calls_equal_are_equal_and_print_the_same(same: tuple[str, ...]) -> None:
    for other in same[1:]:
        assert _nuget(same[0]) == _nuget(other), (same[0], other)
        assert nuget_key(same[0]) == nuget_key(other), (same[0], other)


@pytest.mark.parametrize("text", ["", "[1.0,2.0)", "[1.0]", "1.*", "$(Version)", "1.0.0.0.0", "v1.0.0", "1.0-",
                                  "1." + "1" * MAX_VERSION_CHARS,
                                  "1.0.0-" + ".".join(["a"] * (MAX_VERSION_TOKENS + 1))])
def test_text_that_is_not_a_nuget_version_has_no_order(text: str) -> None:
    assert nuget_order(text) is None


def test_nuget_keys_are_normalized_text() -> None:
    assert [nuget_key(v) for v in ("1.0", "1.0.0.0", "3.8.0.7", "1.0.0-RC1", "1.0.0+sha", "1.0.0-beta.01")] == [
        "1.0.0", "1.0.0", "3.8.0.7", "1.0.0-rc1", "1.0.0", "1.0.0-beta.1"]


def test_the_feeds_order_maven_and_nuget_with_these_and_other_registries_as_before() -> None:
    assert malicious_feed.version_order("Maven", "2.0-beta9") == maven_order("2.0-beta9")
    assert malicious_feed.version_order("NuGet", "3.8.0.7") == nuget_order("3.8.0.7")
    assert malicious_feed.version_key("Maven", "1.0.0") == malicious_feed.version_key("Maven", "1-ga") == "1"
    assert malicious_feed.version_key("NuGet", "1.0") == "1.0.0"
    assert malicious_feed.version_order("npm", "1.2.3") == (1, 2, 3, (1,))
    assert malicious_feed.version_order("Go", "v1.2.3") == (1, 2, 3, (1,))


def test_a_range_bound_orders_on_its_registry() -> None:
    """A feed range evaluates on the registry's order: Log4Shell's first interval opens at
    2.0-beta9, which semver cannot read, and NuGet's fourth number sits inside a range."""
    maven = malicious_feed.Range("2.0-beta9", "2.3.1", None, "Maven")
    assert [maven.admits(v) for v in ("2.0-alpha1", "2.0-beta9", "2.0-rc2", "2.3.0", "2.3.1")] == [
        False, True, True, True, False]
    nuget = malicious_feed.Range("3.8.0", "3.8.1", None, "NuGet")
    assert [nuget.admits(v) for v in ("3.7.9", "3.8.0", "3.8.0.7", "3.8.1-beta", "3.8.1")] == [
        False, True, True, True, False]
