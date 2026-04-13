from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass, field
from typing import Literal

try:
    import aiodns  # type: ignore[import-not-found]
except ImportError:
    aiodns = None  # type: ignore[assignment]


TcpVerdict = Literal["open", "closed", "filtered", "error"]
TlsVerdict = Literal["handshake_ok", "tcp_rst", "tls_alert", "silent_drop", "timeout", "error"]
DnsVerdict = Literal["ok", "nxdomain", "timeout", "servfail", "error"]


@dataclass(slots=True)
class TcpResult:
    verdict: TcpVerdict
    latency_ms: float
    error: str | None = None
    bytes_spent: int = 120


@dataclass(slots=True)
class TlsResult:
    verdict: TlsVerdict
    latency_ms: float
    peer_cert_subject: str | None = None
    error: str | None = None
    bytes_spent: int = 3500


@dataclass(slots=True)
class DnsResult:
    verdict: DnsVerdict
    latency_ms: float
    rcode: str | None = None
    answers: list[str] = field(default_factory=list)
    cname_chain: list[str] = field(default_factory=list)
    error: str | None = None
    bytes_spent: int = 200


@dataclass(slots=True)
class Hop:
    index: int
    host: str | None
    loss_pct: float
    avg_ms: float


async def tcp_connect(ip: str, port: int, timeout: float) -> TcpResult:
    t0 = time.monotonic()
    try:
        fut = asyncio.open_connection(ip, port)
        _reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await writer.wait_closed()
        return TcpResult(verdict="open", latency_ms=(time.monotonic() - t0) * 1000.0)
    except TimeoutError:
        return TcpResult(verdict="filtered", latency_ms=(time.monotonic() - t0) * 1000.0)
    except ConnectionRefusedError as e:
        return TcpResult(
            verdict="closed", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e)
        )
    except OSError as e:
        msg = str(e).lower()
        if "no route" in msg or "network is unreachable" in msg or "host is unreachable" in msg:
            return TcpResult(verdict="error", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))
        if "connection reset" in msg:
            return TcpResult(verdict="closed", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))
        return TcpResult(verdict="error", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))


async def tls_handshake(ip: str, port: int, sni: str, timeout: float) -> TlsResult:
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        fut = asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni)
        _reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        peer_cert = None
        try:
            transport = writer.get_extra_info("ssl_object")
            if transport is not None:
                cert = transport.getpeercert(binary_form=False) or {}
                subject = cert.get("subject")
                if subject:
                    peer_cert = ", ".join("=".join(t) for rdn in subject for t in rdn)
        except Exception:  # noqa: BLE001
            peer_cert = None
        writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await writer.wait_closed()
        return TlsResult(
            verdict="handshake_ok",
            latency_ms=(time.monotonic() - t0) * 1000.0,
            peer_cert_subject=peer_cert,
        )
    except TimeoutError:
        return TlsResult(verdict="silent_drop", latency_ms=(time.monotonic() - t0) * 1000.0)
    except ConnectionResetError as e:
        return TlsResult(verdict="tcp_rst", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))
    except ssl.SSLError as e:
        return TlsResult(verdict="tls_alert", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))
    except ConnectionRefusedError as e:
        return TlsResult(verdict="tcp_rst", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))
    except OSError as e:
        msg = str(e).lower()
        if "reset" in msg:
            return TlsResult(verdict="tcp_rst", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))
        return TlsResult(verdict="error", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))


_REALISTIC_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


async def tls_http_probe(ip: str, port: int, sni: str, timeout: float) -> TcpResult:
    """Stealth-friendly reachability probe.

    Completes a TLS handshake, sends a realistic HTTP GET with browser-like
    headers, reads some of the response, and closes gracefully. Produces
    user-indistinguishable traffic: normal ACK ratio, non-zero payload,
    graceful close. Roughly 5 KB of data per probe.

    Verdicts align with `TcpResult.verdict`:
    - "open"     → TLS + HTTP exchange succeeded (reachable, service live)
    - "closed"   → endpoint rejected TLS or reset mid-request (reachable)
    - "filtered" → timeout or silent drop before any bytes flowed
    - "error"    → network-level error (unreachable)
    """
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with contextlib.suppress(NotImplementedError, ssl.SSLError):
        ctx.set_alpn_protocols(["h2", "http/1.1"])

    server_hostname = sni or None
    try:
        fut = asyncio.open_connection(ip, port, ssl=ctx, server_hostname=server_hostname)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
    except TimeoutError:
        return TcpResult(
            verdict="filtered",
            latency_ms=(time.monotonic() - t0) * 1000.0,
            bytes_spent=500,
        )
    except ssl.SSLError as e:
        return TcpResult(
            verdict="closed",
            latency_ms=(time.monotonic() - t0) * 1000.0,
            error=f"tls:{e}",
            bytes_spent=3500,
        )
    except ConnectionResetError as e:
        return TcpResult(
            verdict="closed",
            latency_ms=(time.monotonic() - t0) * 1000.0,
            error=str(e),
            bytes_spent=200,
        )
    except ConnectionRefusedError as e:
        return TcpResult(
            verdict="closed",
            latency_ms=(time.monotonic() - t0) * 1000.0,
            error=str(e),
            bytes_spent=120,
        )
    except OSError as e:
        return TcpResult(
            verdict="error",
            latency_ms=(time.monotonic() - t0) * 1000.0,
            error=str(e),
            bytes_spent=120,
        )

    host = sni or ip
    request = (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {_REALISTIC_USER_AGENT}\r\n"
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
        "Accept-Language: en-US,en;q=0.9\r\n"
        "Accept-Encoding: gzip, deflate\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode()
    response_bytes = 0
    try:
        writer.write(request)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        response_bytes = len(data)
    except (TimeoutError, ConnectionError, OSError):
        response_bytes = 0
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError, OSError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)

    return TcpResult(
        verdict="open",
        latency_ms=(time.monotonic() - t0) * 1000.0,
        bytes_spent=len(request) + max(response_bytes, 1500),
    )


async def dns_query(resolver: str, domain: str, rtype: str, timeout: float) -> DnsResult:
    t0 = time.monotonic()
    if aiodns is None:
        return DnsResult(verdict="error", latency_ms=0.0, error="aiodns not installed")
    r = aiodns.DNSResolver(nameservers=[resolver], timeout=timeout, tries=1)
    try:
        ans = await asyncio.wait_for(r.query(domain, rtype), timeout=timeout + 1.0)
    except TimeoutError:
        return DnsResult(verdict="timeout", latency_ms=(time.monotonic() - t0) * 1000.0)
    except aiodns.error.DNSError as e:
        code = getattr(e, "args", [None])[0]
        if code == aiodns.error.ARES_ENOTFOUND:
            return DnsResult(
                verdict="nxdomain",
                latency_ms=(time.monotonic() - t0) * 1000.0,
                rcode="NXDOMAIN",
            )
        if code == aiodns.error.ARES_ENODATA:
            return DnsResult(
                verdict="ok",
                latency_ms=(time.monotonic() - t0) * 1000.0,
                rcode="NODATA",
                answers=[],
            )
        return DnsResult(
            verdict="servfail" if code else "error",
            latency_ms=(time.monotonic() - t0) * 1000.0,
            rcode=f"ARES_{code}",
            error=str(e),
        )
    except Exception as e:  # noqa: BLE001
        return DnsResult(verdict="error", latency_ms=(time.monotonic() - t0) * 1000.0, error=str(e))

    answers: list[str] = []
    cname_chain: list[str] = []
    for a in ans or []:
        if rtype in ("A", "AAAA") and hasattr(a, "host"):
            answers.append(a.host)
        elif rtype == "CNAME" and hasattr(a, "cname"):
            cname_chain.append(a.cname)
        else:
            answers.append(str(a))
    return DnsResult(
        verdict="ok",
        latency_ms=(time.monotonic() - t0) * 1000.0,
        rcode="NOERROR",
        answers=answers,
        cname_chain=cname_chain,
    )


async def traceroute_tcp(ip: str, port: int, max_hops: int, timeout: float) -> list[Hop]:
    mtr = shutil.which("mtr")
    if not mtr:
        return []
    cmd = [
        mtr,
        "-T",
        "-P",
        str(port),
        "-c",
        "3",
        "-m",
        str(max_hops),
        "--report-json",
        "--no-dns",
        ip,
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        return []
    except FileNotFoundError:
        return []
    try:
        data = json.loads(stdout.decode("utf-8", "ignore"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []
    hubs = data.get("report", {}).get("hubs", [])
    hops: list[Hop] = []
    for h in hubs:
        hops.append(
            Hop(
                index=int(h.get("count", 0)),
                host=h.get("host") if h.get("host") != "???" else None,
                loss_pct=float(h.get("Loss%", 0.0)),
                avg_ms=float(h.get("Avg", 0.0)),
            )
        )
    return hops


async def resolve_bulk(
    domains: list[str],
    resolvers: list[str],
    concurrent: int = 200,
    timeout: float = 5.0,
) -> dict[str, list[str]]:
    if aiodns is None:
        return {}
    sem = asyncio.Semaphore(concurrent)
    out: dict[str, list[str]] = {}

    async def _one(d: str) -> None:
        async with sem:
            for rv in resolvers:
                r = await dns_query(rv, d, "A", timeout)
                if r.verdict == "ok" and r.answers:
                    out[d] = r.answers
                    return

    await asyncio.gather(*(_one(d) for d in domains), return_exceptions=True)
    return out


def ipv6_available() -> bool:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.close()
        return True
    except OSError:
        return False


def public_egress_ip(timeout: float = 5.0) -> str | None:
    import urllib.request

    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                return resp.read().decode().strip()
        except Exception:  # noqa: BLE001
            continue
    return None
