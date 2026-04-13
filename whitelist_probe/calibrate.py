from __future__ import annotations

from dataclasses import dataclass, field

from whitelist_probe.probe import TcpResult


@dataclass(slots=True)
class CalibrationProfile:
    """Learnt from known-allowed / known-blocked control probes.

    Distinguishes filter-side silent-drop from endpoint-side RST/refusal by
    comparing observed verdict distributions and latencies.
    """

    allowed_latency_ms: list[float] = field(default_factory=list)
    blocked_latency_ms: list[float] = field(default_factory=list)
    allowed_verdicts: dict[str, int] = field(default_factory=dict)
    blocked_verdicts: dict[str, int] = field(default_factory=dict)

    def add(self, kind: str, result: TcpResult) -> None:
        assert kind in ("allowed", "blocked")
        vs = self.allowed_verdicts if kind == "allowed" else self.blocked_verdicts
        lat = self.allowed_latency_ms if kind == "allowed" else self.blocked_latency_ms
        vs[result.verdict] = vs.get(result.verdict, 0) + 1
        lat.append(result.latency_ms)

    @property
    def block_signature(self) -> str:
        """What verdict dominates on known-blocked targets?"""
        if not self.blocked_verdicts:
            return "unknown"
        return max(self.blocked_verdicts.items(), key=lambda kv: kv[1])[0]

    def classify(self, result: TcpResult) -> str:
        """Map a raw TCP verdict into a whitelist-sense label:

        - 'whitelisted_open' (SYN-ACK, target live)
        - 'whitelisted_closed' (endpoint RST, target reachable but no service)
        - 'blocked' (silent drop / verdict matches blocked signature)
        - 'unknown' (ambiguous)
        """
        v = result.verdict
        if v == "open":
            return "whitelisted_open"
        if v == "closed":
            # Endpoint-side RST usually means we reached the host; still whitelisted.
            return "whitelisted_closed"
        if v == "filtered":
            return "blocked"
        return "unknown"

    def to_dict(self) -> dict:
        return {
            "allowed_verdicts": self.allowed_verdicts,
            "blocked_verdicts": self.blocked_verdicts,
            "block_signature": self.block_signature,
            "allowed_latency_ms": {
                "n": len(self.allowed_latency_ms),
                "avg": (
                    sum(self.allowed_latency_ms) / len(self.allowed_latency_ms)
                    if self.allowed_latency_ms
                    else None
                ),
            },
            "blocked_latency_ms": {
                "n": len(self.blocked_latency_ms),
                "avg": (
                    sum(self.blocked_latency_ms) / len(self.blocked_latency_ms)
                    if self.blocked_latency_ms
                    else None
                ),
            },
        }
