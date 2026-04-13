from __future__ import annotations

from whitelist_probe.insights import (
    CATEGORY_MAP,
    CategoryRate,
    _categorize,
    _compute_category_rates,
    _compute_tier_rates,
    _openness_score,
    _reachable_by_l3,
    _reachable_by_sni,
    _stars,
    _tier_slices,
)


def test_categorize_known():
    assert _categorize("facebook.com") == "social"
    assert _categorize("github.com") == "tech"
    assert _categorize("wikipedia.org") == "reference"


def test_categorize_subdomain_falls_back_to_etld1():
    assert _categorize("www.facebook.com") == "social"
    assert _categorize("mail.google.com") == "email"
    assert _categorize("m.wikipedia.org") == "reference"


def test_categorize_unknown():
    assert _categorize("weirdblog12345.example") == "other"


def test_reachable_by_l3_with_pytricia():
    cidrs = ["1.2.3.0/24", "8.8.8.0/24"]
    domain_ips = [
        ("a.com", 1, "1.2.3.4"),
        ("b.com", 2, "8.8.8.8"),
        ("c.com", 3, "9.9.9.9"),
    ]
    per = _reachable_by_l3(cidrs, domain_ips)
    assert per["a.com"] is True
    assert per["b.com"] is True
    assert per["c.com"] is False


def test_reachable_by_sni_case_insensitive():
    per = _reachable_by_sni(["example.com", "Foo.com"], ["Example.com", "bar.com", "foo.com"])
    assert per["Example.com"] is True
    assert per["bar.com"] is False
    assert per["foo.com"] is True


def test_tier_slices_boundaries():
    domains = [f"d{i}.com" for i in range(2500)]
    slices = _tier_slices(domains)
    assert len(slices["top-100"]) == 100
    assert len(slices["top-1k"]) == 900
    assert len(slices["top-10k"]) == 1500


def test_tier_rates_partial_coverage():
    slices = {"top-100": ["a", "b", "c", "d"]}
    per = {"a": True, "b": True, "c": False}
    rates = _compute_tier_rates(slices, per)
    assert abs(rates["top-100"] - 2 / 3) < 1e-6


def test_category_rates_filter_small_samples():
    per = {
        "facebook.com": False,
        "twitter.com": False,
        "github.com": True,
        "stackoverflow.com": True,
        "jpmorganchase.com": True,
    }
    rates = _compute_category_rates(per)
    cats = {c.category for c in rates}
    assert "social" in cats
    assert "tech" in cats
    assert "banking" not in cats  # only one sample


def test_openness_score_weighting():
    rates = {"top-100": 1.0, "top-1k": 1.0, "top-10k": 1.0}
    assert _openness_score(rates) == 1.0
    rates = {"top-100": 1.0, "top-1k": 0.0, "top-10k": 0.0}
    assert _openness_score(rates) == 0.5


def test_stars_thresholds():
    assert _stars(1.0) == 5
    assert _stars(0.85) == 5
    assert _stars(0.7) == 4
    assert _stars(0.5) == 3
    assert _stars(0.25) == 2
    assert _stars(0.05) == 1
    assert _stars(0.0) == 0


def test_category_map_non_empty_and_sanitized():
    assert len(CATEGORY_MAP) > 50
    for domain, cat in CATEGORY_MAP.items():
        assert isinstance(domain, str) and domain
        assert isinstance(cat, str) and cat
        assert " " not in domain
        assert domain == domain.lower()


def test_category_rate_dataclass_rate_computation():
    c = CategoryRate("social", reached=3, total=10)
    assert c.rate == 0.3
    empty = CategoryRate("empty", reached=0, total=0)
    assert empty.rate == 0.0
