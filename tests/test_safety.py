from __future__ import annotations

import pytest

from whitelist_probe.safety import ByteBudget, is_probeable


@pytest.mark.parametrize(
    "ip",
    [
        # RFC1918
        "10.0.0.1", "172.16.0.5", "192.168.1.1",
        # RFC6598 CGNAT
        "100.64.0.1",
        # Loopback / link-local / multicast
        "127.0.0.1", "169.254.1.1", "224.0.0.1",
        # Documentation / TEST-NET / benchmarking
        "192.0.2.5", "198.51.100.5", "203.0.113.5", "198.18.0.1",
        # Unspecified / reserved
        "0.0.0.0",
    ],
)
def test_reserved_ipv4_not_probeable(ip: str) -> None:
    assert is_probeable(ip) is False


@pytest.mark.parametrize(
    "ip", ["1.1.1.1", "8.8.8.8", "142.250.190.46", "151.101.1.69"]
)
def test_public_ipv4_is_probeable(ip: str) -> None:
    assert is_probeable(ip) is True


@pytest.mark.parametrize(
    "ip",
    [
        "::1",               # loopback
        "fe80::1",           # link-local
        "fc00::1",           # unique local
        "ff02::1",           # multicast
    ],
)
def test_reserved_ipv6_not_probeable(ip: str) -> None:
    assert is_probeable(ip) is False


def test_public_ipv6_is_probeable() -> None:
    assert is_probeable("2606:4700:4700::1111") is True  # Cloudflare DNS


def test_byte_budget_tracks_spent_mb():
    b = ByteBudget(warn_mb=1, halt_mb=2)
    assert b.spent_mb == 0.0
    assert b.halted is False
    b.add(512 * 1024)   # 0.5 MB
    assert 0.49 < b.spent_mb < 0.51
    assert b.halted is False


def test_byte_budget_halt_threshold():
    b = ByteBudget(warn_mb=1, halt_mb=1)
    assert b.halted is False
    b.add(1024 * 1024)   # exactly 1 MB
    assert b.halted is True


def test_byte_budget_warn_is_idempotent(capfd):
    b = ByteBudget(warn_mb=1, halt_mb=10)
    b.add(1024 * 1024 + 1)      # crosses warn
    b.add(1024 * 1024)          # should NOT re-warn
    out = capfd.readouterr().out
    # Warning printed exactly once
    assert out.count("[safety] warning") == 1
