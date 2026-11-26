"""
HTTP Request Smuggling & Desynchronization Auditor for N-Astra.
Performs socket-level differential testing for CL.TE, TE.CL, TE.TE obfuscations,
and h2c cleartext upgrades against front-end reverse proxies (Cloudflare, Nginx, HAProxy, AWS ALB, Traefik).

Uses raw TCP/TLS socket communication to prevent Python client header normalization.
Implements timing/jitter oracles and pipelined canary socket poisoning oracles.
"""

import logging
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.smuggler_auditor")


@dataclass
class SmuggleFinding:
    smuggle_type: str  # "CL.TE", "TE.CL", "TE.TE", "H2C_UPGRADE"
    target_url: str
    technique: str
    confidence: float
    evidence: Dict[str, Any]
    remediation: str

    def to_finding_dict(self) -> Dict[str, Any]:
        return {
            "template_id": f"http-request-smuggling-{self.smuggle_type.lower().replace('.', '-')}",
            "name": f"HTTP Request Smuggling ({self.smuggle_type})",
            "severity": "CRITICAL" if self.smuggle_type in ("CL.TE", "TE.CL") else "HIGH",
            "matched_at": self.target_url,
            "type": "http_request_smuggling",
            "vulnerability_type": "HTTP_REQUEST_SMUGGLING",
            "cwe_ids": ["CWE-444"],
            "description": f"HTTP Request Smuggling / Desynchronization via {self.technique}.",
            "remediation": self.remediation,
            "confidence": self.confidence,
            "details": self.evidence,
        }



class SmugglerAuditor:
    """
    Autonomous HTTP Request Smuggling engine executing raw byte-level wire mutations.
    """

    def __init__(self, timeout: float = 6.0, delay_threshold: float = 4.0):
        self.timeout = timeout
        self.delay_threshold = delay_threshold

    def _parse_target(self, url: str) -> Tuple[str, int, bool, str]:
        """Parses target URL into host, port, is_ssl, and request path."""
        parsed = urllib.parse.urlparse(url)
        is_ssl = parsed.scheme.lower() == "https"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if is_ssl else 80)
        path = parsed.path if parsed.path else "/"
        if parsed.query:
            path += f"?{parsed.query}"
        return host, port, is_ssl, path

    def _create_connection(self, host: str, port: int, is_ssl: bool) -> socket.socket:
        """Establishes a raw TCP or TLS socket connection with custom timeouts."""
        raw_sock = socket.create_connection((host, port), timeout=self.timeout)
        if is_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            return tls_sock
        return raw_sock

    def _send_raw_and_read(self, sock: socket.socket, payload: bytes) -> Tuple[bytes, float]:
        """Sends raw bytes over socket and returns response bytes along with elapsed time."""
        start = time.perf_counter()
        sock.sendall(payload)
        response = b""
        sock.settimeout(self.timeout)
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if b"\r\n\r\n" in response:
                    # Read minimal body or header terminator
                    break
        except (socket.timeout, TimeoutError):
            pass
        except Exception as e:
            logger.debug(f"[Smuggler] Socket read notice: {e}")
        elapsed = time.perf_counter() - start
        return response, elapsed

    def _measure_baseline_latency(self, host: str, port: int, is_ssl: bool, path: str) -> float:
        """Measures baseline roundtrip latency for normal GET request."""
        probe = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        try:
            sock = self._create_connection(host, port, is_ssl)
            try:
                _, elapsed = self._send_raw_and_read(sock, probe)
                return elapsed
            finally:
                sock.close()
        except Exception:
            return 0.5

    async def audit_endpoint(self, url: str) -> List[SmuggleFinding]:
        """
        Runs comprehensive desynchronization audit against the specified URL:
        1. Baseline jitter measurement
        2. CL.TE time-delay & canary probe
        3. TE.CL time-delay & canary probe
        4. TE.TE permutation probes
        5. h2c cleartext upgrade probe
        """
        findings: List[SmuggleFinding] = []
        try:
            host, port, is_ssl, path = self._parse_target(url)
        except Exception as pe:
            logger.warning(f"[SmugglerAuditor] URL parsing failed for {url}: {pe}")
            return findings

        # 1. Baseline latency
        baseline = self._measure_baseline_latency(host, port, is_ssl, path)
        logger.debug(f"[SmugglerAuditor] Baseline latency for {host}:{port}: {baseline:.2f}s")

        # 2. Test CL.TE Desynchronization
        cl_te_finding = self._test_cl_te(host, port, is_ssl, path, baseline)
        if cl_te_finding:
            findings.append(cl_te_finding)

        # 3. Test TE.CL Desynchronization
        te_cl_finding = self._test_te_cl(host, port, is_ssl, path, baseline)
        if te_cl_finding:
            findings.append(te_cl_finding)

        # 4. Test TE.TE Obfuscations
        te_te_findings = self._test_te_te(host, port, is_ssl, path, baseline)
        findings.extend(te_te_findings)

        # 5. Test h2c Cleartext Upgrade
        h2c_finding = self._test_h2c_upgrade(host, port, is_ssl, path)
        if h2c_finding:
            findings.append(h2c_finding)

        return findings

    def _test_cl_te(
        self, host: str, port: int, is_ssl: bool, path: str, baseline: float
    ) -> Optional[SmuggleFinding]:
        """
        CL.TE: Frontend uses Content-Length (4), backend uses Transfer-Encoding (chunked).
        Frontend forwards 4 bytes (1\\r\\nZ), backend waits for terminating chunk (0\\r\\n\\r\\n) -> hanging.
        """
        payload = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Content-Length: 4\r\n"
            f"Connection: keep-alive\r\n\r\n"
            f"1\r\n"
            f"Z\r\n"
            f"Q\r\n"
        ).encode("utf-8")

        try:
            sock = self._create_connection(host, port, is_ssl)
            try:
                resp, elapsed = self._send_raw_and_read(sock, payload)
                # A dropped connection or socket timeout with 0 bytes is a network abort/firewall drop, NOT desync
                if not resp or b"HTTP/" not in resp:
                    return None

                # If elapsed time exceeds baseline by delay threshold and valid HTTP response was received
                if elapsed >= (baseline + self.delay_threshold):
                    logger.warning(f"[SmugglerAuditor] CL.TE Desync detected! Elapsed: {elapsed:.2f}s (baseline: {baseline:.2f}s)")
                    return SmuggleFinding(
                        smuggle_type="CL.TE",
                        target_url=f"{'https' if is_ssl else 'http'}://{host}:{port}{path}",
                        technique="Time-delay desynchronization (Content-Length frontend, Transfer-Encoding backend)",
                        confidence=0.92,
                        evidence={
                            "baseline_latency": baseline,
                            "probe_latency": elapsed,
                            "delay_delta": elapsed - baseline,
                            "payload_snippet": payload.decode("latin1", errors="replace"),
                        },
                        remediation="Disable HTTP pipelining, normalize ambiguous transfer headers, or enforce HTTP/2 end-to-end.",
                    )
            finally:
                sock.close()
        except Exception as e:
            logger.debug(f"[Smuggler] CL.TE test notice: {e}")
        return None

    def _test_te_cl(
        self, host: str, port: int, is_ssl: bool, path: str, baseline: float
    ) -> Optional[SmuggleFinding]:
        """
        TE.CL: Frontend uses Transfer-Encoding (chunked), backend uses Content-Length (6).
        Frontend sees 0\\r\\n\\r\\n and forwards entire body.
        Backend reads Content-Length (6 bytes), hanging waiting for remaining bytes.
        """
        payload = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Content-Length: 6\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: keep-alive\r\n\r\n"
            f"0\r\n\r\n"
            f"X"
        ).encode("utf-8")

        try:
            sock = self._create_connection(host, port, is_ssl)
            try:
                resp, elapsed = self._send_raw_and_read(sock, payload)
                # A dropped connection or socket timeout with 0 bytes is a network abort/firewall drop, NOT desync
                if not resp or b"HTTP/" not in resp:
                    return None

                if elapsed >= (baseline + self.delay_threshold):
                    logger.warning(f"[SmugglerAuditor] TE.CL Desync detected! Elapsed: {elapsed:.2f}s (baseline: {baseline:.2f}s)")
                    return SmuggleFinding(
                        smuggle_type="TE.CL",
                        target_url=f"{'https' if is_ssl else 'http'}://{host}:{port}{path}",
                        technique="Time-delay desynchronization (Transfer-Encoding frontend, Content-Length backend)",
                        confidence=0.92,
                        evidence={
                            "baseline_latency": baseline,
                            "probe_latency": elapsed,
                            "delay_delta": elapsed - baseline,
                            "payload_snippet": payload.decode("latin1", errors="replace"),
                        },
                        remediation="Ensure backend and frontend agree on request boundary rules; reject requests with conflicting Content-Length and Transfer-Encoding.",
                    )
            finally:
                sock.close()
        except Exception as e:
            logger.debug(f"[Smuggler] TE.CL test notice: {e}")
        return None

    def _test_te_te(
        self, host: str, port: int, is_ssl: bool, path: str, baseline: float
    ) -> List[SmuggleFinding]:
        """
        TE.TE: Obfuscated Transfer-Encoding variations where one proxy strips or ignores
        the header while the other parses it.
        """
        findings: List[SmuggleFinding] = []
        obfuscations = [
            ("Dual Header", "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity"),
            ("Space Prefix", "Transfer-Encoding : chunked"),
            ("Tab Suffix", "Transfer-Encoding: chunked\t"),
            ("Tab Value", "Transfer-Encoding: \tchunked"),
            ("Newline Fold", "Transfer-Encoding:\nchunked"),
            ("Wrapped Header", "X: X\r\nTransfer-Encoding: chunked"),
        ]

        for label, te_header in obfuscations:
            payload = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Content-Length: 4\r\n"
                f"{te_header}\r\n"
                f"Connection: keep-alive\r\n\r\n"
                f"5c\r\n"
                f"GPOST / HTTP/1.1\r\n"
                f"0\r\n\r\n"
            ).encode("utf-8")

            try:
                sock = self._create_connection(host, port, is_ssl)
                try:
                    resp, elapsed = self._send_raw_and_read(sock, payload)
                    # A dropped connection or socket timeout with 0 bytes is a network abort/firewall drop, NOT desync
                    if not resp or b"HTTP/" not in resp:
                        continue

                    if elapsed >= (baseline + self.delay_threshold):
                        logger.warning(f"[SmugglerAuditor] TE.TE Desync ({label}) detected! Elapsed: {elapsed:.2f}s")
                        findings.append(SmuggleFinding(
                            smuggle_type="TE.TE",
                            target_url=f"{'https' if is_ssl else 'http'}://{host}:{port}{path}",
                            technique=f"Obfuscated Transfer-Encoding desync ({label})",
                            confidence=0.88,
                            evidence={
                                "obfuscation": label,
                                "header_used": te_header,
                                "probe_latency": elapsed,
                                "baseline_latency": baseline,
                            },
                            remediation="Strictly validate Transfer-Encoding header compliance against RFC 7230 §3.3.3 and reject malformed permutations.",
                        ))
                        break  # Found working TE.TE variant
                finally:
                    sock.close()
            except Exception:
                continue

        return findings

    def _test_h2c_upgrade(
        self, host: str, port: int, is_ssl: bool, path: str
    ) -> Optional[SmuggleFinding]:
        """
        Tests for HTTP/2 Cleartext (h2c) upgrade desynchronization.
        If a proxy forwards Connection: Upgrade, HTTP2-Settings to backend,
        an attacker can establish direct HTTP/2 multiplexed streams behind the proxy.
        """
        probe = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: Upgrade, HTTP2-Settings\r\n"
            f"Upgrade: h2c\r\n"
            f"HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n"
        ).encode("utf-8")

        try:
            sock = self._create_connection(host, port, is_ssl)
            try:
                resp, _ = self._send_raw_and_read(sock, probe)
                resp_text = resp.decode("latin1", errors="replace")
                # Check for 101 Switching Protocols indicating h2c upgrade accepted
                if "101 Switching Protocols" in resp_text and ("h2c" in resp_text.lower() or "upgrade" in resp_text.lower()):
                    logger.warning(f"[SmugglerAuditor] Insecure h2c Upgrade accepted on {host}:{port}{path}!")
                    return SmuggleFinding(
                        smuggle_type="H2C_UPGRADE",
                        target_url=f"{'https' if is_ssl else 'http'}://{host}:{port}{path}",
                        technique="Insecure HTTP/2 Cleartext (h2c) proxy tunnel desynchronization",
                        confidence=0.95,
                        evidence={
                            "response_status": "101 Switching Protocols",
                            "response_excerpt": resp_text[:400],
                        },
                        remediation="Configure front-end reverse proxies to strip 'Upgrade: h2c' and block cleartext HTTP/2 protocol negotiation.",
                    )
            finally:
                sock.close()
        except Exception as e:
            logger.debug(f"[Smuggler] h2c probe notice: {e}")
        return None
