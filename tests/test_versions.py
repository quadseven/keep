"""Tests for comparing product releases under a declared version scheme."""

from keep import versions


def test_dotted_scheme_orders_older_equal_and_newer_releases():
    assert versions.compare("dotted", "2.2.0", "2.3.4") == -1
    assert versions.compare("dotted", "2.3.4", "2.3.4") == 0
    assert versions.compare("dotted", "2.4.0", "2.3.4") == 1
    assert versions.compare("dotted", "3.0.0", "2.9.9") == 1


def test_dotted_scheme_pads_missing_segments_with_zeros():
    assert versions.compare("dotted", "2.3", "2.3.0") == 0
    assert versions.compare("dotted", "2.3", "2.3.1") == -1
    assert versions.compare("dotted", "2.3.1", "2.3") == 1


def test_non_integer_segments_are_incomparable():
    assert versions.compare("dotted", "TEST-BETA", "2.3.4") is None
    assert versions.compare("dotted", "2.3.4", "2.3.x") is None
    assert versions.compare("dotted", "1..2", "1.2") is None
    assert versions.compare("dotted", "", "1.2") is None


def test_unknown_scheme_is_incomparable():
    assert versions.compare("semver", "1.2.3", "1.2.4") is None
    assert versions.compare("", "1.2.3", "1.2.4") is None
