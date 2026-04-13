from __future__ import annotations

from types import SimpleNamespace

from whitelist_probe.trie import PrefixNode, Trie, make_node, prior_for, sprt_step

TRIE_CFG = SimpleNamespace(
    prior_cloud=0.85,
    prior_cdn=0.80,
    prior_isp=0.30,
    prior_residential=0.20,
    prior_bogon=0.01,
    prior_default=0.40,
    accept_threshold=0.75,
    reject_threshold=0.25,
)


def test_prior_for_cloud_provider():
    assert prior_for("aws", TRIE_CFG) == 0.85
    assert prior_for("cloudflare", TRIE_CFG) == 0.80
    assert prior_for("residential", TRIE_CFG) == 0.20
    assert prior_for(None, TRIE_CFG) == 0.40


def test_posterior_updates_with_hits():
    n = make_node("1.2.3.0/24", "aws", TRIE_CFG)
    initial = n.posterior
    n.update(hits=3, probes=3)
    assert n.posterior > initial
    assert n.n_probes == 3
    assert n.n_hits == 3


def test_posterior_drops_with_misses():
    n = make_node("10.0.0.0/8", "residential", TRIE_CFG)
    initial = n.posterior
    n.update(hits=0, probes=5)
    assert n.posterior < initial


def test_bisect_splits_prefix():
    t = Trie()
    t.add(PrefixNode(prefix="192.168.0.0/16", alpha=1.0, beta=1.0))
    a, b = t.bisect("192.168.0.0/16")
    assert a == "192.168.0.0/17"
    assert b == "192.168.128.0/17"


def test_coalesce_merges_sibling_acceptances():
    t = Trie()
    a = make_node("10.0.0.0/25", "aws", TRIE_CFG)
    b = make_node("10.0.0.128/25", "aws", TRIE_CFG)
    a.update(hits=10, probes=10)
    b.update(hits=10, probes=10)
    t.add(a)
    t.add(b)
    coalesced = t.coalesce(accept_threshold=0.75)
    assert "10.0.0.0/24" in coalesced
    assert "10.0.0.0/25" not in coalesced
    assert "10.0.0.128/25" not in coalesced


def test_coalesce_keeps_unpaired_accepted():
    t = Trie()
    a = make_node("10.0.0.0/25", "aws", TRIE_CFG)
    a.update(hits=10, probes=10)
    t.add(a)
    b = make_node("10.0.0.128/25", "aws", TRIE_CFG)
    b.update(hits=0, probes=10)
    t.add(b)
    coalesced = t.coalesce(accept_threshold=0.75)
    assert "10.0.0.0/25" in coalesced
    assert "10.0.0.0/24" not in coalesced


def test_coalesce_transitive_merge():
    t = Trie()
    for p in ("10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"):
        n = make_node(p, "aws", TRIE_CFG)
        n.update(hits=5, probes=5)
        t.add(n)
    coalesced = t.coalesce(accept_threshold=0.75)
    assert "10.0.0.0/24" in coalesced
    for p in ("10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"):
        assert p not in coalesced


def test_sprt_accept_then_reject():
    # Many hits → accept H1
    r = sprt_step(n_hits=20, n_probes=20, p0=0.1, p1=0.9)
    assert r.decision == "accept"
    # Many misses → reject H1
    r = sprt_step(n_hits=0, n_probes=20, p0=0.1, p1=0.9)
    assert r.decision == "reject"


def test_sprt_continue_on_few_samples():
    r = sprt_step(n_hits=1, n_probes=1, p0=0.1, p1=0.9)
    assert r.decision == "continue"


def test_uncertain_accepted_rejected_categorization():
    t = Trie()
    a = make_node("1.0.0.0/24", "aws", TRIE_CFG)
    a.update(hits=10, probes=10)
    b = make_node("2.0.0.0/24", "aws", TRIE_CFG)
    b.update(hits=0, probes=10)
    c = make_node("3.0.0.0/24", "aws", TRIE_CFG)
    c.update(hits=5, probes=10)
    t.add(a)
    t.add(b)
    t.add(c)
    assert "1.0.0.0/24" in {n.prefix for n in t.accepted_prefixes(0.75)}
    assert "2.0.0.0/24" in {n.prefix for n in t.rejected_prefixes(0.25)}
    assert "3.0.0.0/24" in {n.prefix for n in t.uncertain_prefixes(0.25, 0.75)}
