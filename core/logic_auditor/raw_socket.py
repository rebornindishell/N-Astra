"""
Raw Wire Socket Transport & Protocol-Level Mutator
=================================================
Provides low-level TCP and TLS/SSL byte-stream transmission for protocol-level fuzzing
(HTTP Request Smuggling, CRLF header injection, transfer-encoding desynchronization)
and millisecond Single-Packet Concurrency synchronization (Race Conditions, limit-overruns,
double-spend, TOCTOU state window exploitation).

Strictly adheres to AGENTS.md Invariant #2: Zero target hardcoding.
"""

import concurrent.futures
import logging
import socket
import ssl
import threading
import time
import urllib.parse
from typing import Dict, List, Optional, Tuple, Any

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.raw_socket")


class RawWireSocket:
    """
    Direct TCP/TLS socket transport for sending raw byte streams and receiving
    unfiltered wire responses without client-side RFC sanitization.
    """

    DEFAULT_TIMEOUT = 10.0

    @classmethod
    def send_raw_bytes(
        cls,
        target_url: str,
        raw_bytes: bytes,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> Tuple[int, Dict[str, str], str, float]:
        """
        Transmits raw bytes over a plain TCP or TLS socket.
        Returns:
            (status_code: int, headers: Dict[str, str], body: str, latency_ms: float)
        """
        parsed = urllib.parse.urlparse(target_url)
        host = parsed.hostname or "127.0.0.1"
        is_ssl = parsed.scheme == "https"
        port = parsed.port or (443 if is_ssl else 80)

        t_start = time.perf_counter()
        sock = None
        try:
            raw_sock = socket.create_connection((host, port), timeout=timeout)
            if is_ssl:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(raw_sock, server_hostname=host)
            else:
                sock = raw_sock

            sock.settimeout(timeout)
            sock.sendall(raw_bytes)

            response_data = bytearray()
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response_data.extend(chunk)
                    if len(response_data) > 200000:  # 200KB ceiling to prevent infinite streams
                        break
                except socket.timeout:
                    break

            latency_ms = (time.perf_counter() - t_start) * 1000.0
            status_code, headers, body = cls._parse_raw_http_response(bytes(response_data))
            return status_code, headers, body, latency_ms

        except Exception as exc:
            latency_ms = (time.perf_counter() - t_start) * 1000.0
            logger.debug(f"[RawWireSocket] Transmission exception against {host}:{port}: {exc}")
            return 0, {}, "", latency_ms
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

    @classmethod
    def _parse_raw_http_response(cls, raw_data: bytes) -> Tuple[int, Dict[str, str], str]:
        """
        Parses raw HTTP/1.x wire response bytes into status code, headers, and body sample.
        """
        if not raw_data:
            return 0, {}, ""

        try:
            # Separate headers and body by \r\n\r\n or \n\n
            if b"\r\n\r\n" in raw_data:
                header_part, body_part = raw_data.split(b"\r\n\r\n", 1)
            elif b"\n\n" in raw_data:
                header_part, body_part = raw_data.split(b"\n\n", 1)
            else:
                header_part, body_part = raw_data, b""

            header_text = header_part.decode("iso-8859-1", errors="replace")
            body_text = body_part.decode("utf-8", errors="replace")

            lines = header_text.splitlines()
            if not lines:
                return 0, {}, body_text

            # Parse status line (e.g. HTTP/1.1 200 OK)
            status_line = lines[0].strip()
            status_code = 200
            parts = status_line.split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    hk, hv = line.split(":", 1)
                    headers[hk.strip().lower()] = hv.strip()

            return status_code, headers, body_text

        except Exception as pe:
            logger.debug(f"[RawWireSocket] Response parse notice: {pe}")
            return 0, {}, raw_data.decode("utf-8", errors="replace")


class SinglePacketRaceEngine:
    """
    Millisecond Single-Packet Concurrency Engine (PortSwigger & BlackHat Research Pattern).
    Eliminates TCP/TLS network jitter by synchronizing parallel sockets at a hardware/threading
    barrier: sends headers + all-but-the-last byte across N sockets, holds back the final byte,
    and then releases the final byte simultaneously across all sockets in a single network burst.
    """

    @classmethod
    def build_raw_http11_request(
        cls,
        method: str,
        path_or_url: str,
        headers: Dict[str, str],
        body: str = "",
        host_header: str = "",
    ) -> bytes:
        """Constructs canonical HTTP/1.1 byte stream."""
        parsed = urllib.parse.urlparse(path_or_url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        host = host_header or parsed.netloc or "127.0.0.1"
        hdrs = dict(headers or {})
        if "host" not in [k.lower() for k in hdrs]:
            hdrs["Host"] = host

        body_bytes = body.encode("utf-8") if isinstance(body, str) else (body or b"")
        if body_bytes and "content-length" not in [k.lower() for k in hdrs]:
            hdrs["Content-Length"] = str(len(body_bytes))

        lines = [f"{method.upper()} {path} HTTP/1.1"]
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append("")

        header_bytes = "\r\n".join(lines[:-1]).encode("iso-8859-1") + b"\r\n"
        return header_bytes + body_bytes

    @classmethod
    def execute_synchronized_burst(
        cls,
        target_url: str,
        request_streams: List[bytes],
        timeout: float = 8.0,
    ) -> List[Tuple[int, Dict[str, str], str, float]]:
        """
        Executes N concurrent requests synchronized via a zero-jitter threading barrier.
        Returns list of (status_code, headers, body, latency_ms) tuples.
        """
        num_requests = len(request_streams)
        if num_requests == 0:
            return []

        parsed = urllib.parse.urlparse(target_url)
        host = parsed.hostname or "127.0.0.1"
        is_ssl = parsed.scheme == "https"
        port = parsed.port or (443 if is_ssl else 80)

        barrier = threading.Barrier(num_requests)
        results: List[Optional[Tuple[int, Dict[str, str], str, float]]] = [None] * num_requests

        def _worker(idx: int, req_bytes: bytes):
            sock = None
            t_start = time.perf_counter()
            try:
                # 1. Establish connection
                raw_sock = socket.create_connection((host, port), timeout=timeout)
                if is_ssl:
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    sock = context.wrap_socket(raw_sock, server_hostname=host)
                else:
                    sock = raw_sock

                sock.settimeout(timeout)

                # 2. Split request: prefix (all but last byte) and final byte
                if len(req_bytes) > 1:
                    prefix_bytes = req_bytes[:-1]
                    final_byte = req_bytes[-1:]
                else:
                    prefix_bytes = b""
                    final_byte = req_bytes

                # 3. Transmit prefix
                if prefix_bytes:
                    sock.sendall(prefix_bytes)

                # 4. Wait at barrier for all N workers to prime their sockets
                try:
                    barrier.wait(timeout=5.0)
                except threading.BrokenBarrierError:
                    pass

                # 5. Single-packet synchronization: release final byte simultaneously!
                sock.sendall(final_byte)

                # 6. Read response
                response_data = bytearray()
                while True:
                    try:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        response_data.extend(chunk)
                        if len(response_data) > 200000:
                            break
                    except socket.timeout:
                        break

                latency_ms = (time.perf_counter() - t_start) * 1000.0
                status_code, headers, body = RawWireSocket._parse_raw_http_response(bytes(response_data))
                results[idx] = (status_code, headers, body, latency_ms)

            except Exception as e:
                latency_ms = (time.perf_counter() - t_start) * 1000.0
                logger.debug(f"[SinglePacketRaceEngine] Worker {idx} exception: {e}")
                results[idx] = (0, {}, "", latency_ms)
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

        threads: List[threading.Thread] = []
        for i, stream in enumerate(request_streams):
            t = threading.Thread(target=_worker, args=(i, stream))
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=timeout + 2.0)

        # Fallback for any uncompleted worker
        final_results: List[Tuple[int, Dict[str, str], str, float]] = []
        for r in results:
            if r is not None:
                final_results.append(r)
            else:
                final_results.append((0, {}, "", 0.0))

        return final_results

    @classmethod
    def evaluate_concurrency_anomaly(
        cls,
        responses: List[Tuple[int, Dict[str, str], str, float]],
        expected_limit: int = 1,
    ) -> Dict[str, Any]:
        """
        Falsifiable Concurrency / Race Condition Oracle (AGENTS.md Invariant #8).
        Validates whether simultaneous synchronized requests breached application limits.
        """
        valid_responses = [r for r in responses if r[0] > 0]
        if not valid_responses:
            return {"is_race_condition": False, "success_count": 0, "proof": "No server responses recorded"}

        # Success statuses for state mutation: 200 OK, 201 Created, 204 No Content
        successes = [r for r in valid_responses if r[0] in (200, 201, 204)]
        # Rejection statuses: 400 Bad Request, 409 Conflict, 422 Unprocessable, 429 Too Many Requests
        rejections = [r for r in valid_responses if r[0] in (400, 409, 422, 429, 403)]

        success_count = len(successes)
        is_vulnerable = success_count > expected_limit

        latencies = [r[3] for r in valid_responses]
        jitter_ms = max(latencies) - min(latencies) if latencies else 0.0

        proof_summary = (
            f"Synchronized single-packet burst dispatched {len(responses)} requests (Jitter: {jitter_ms:.1f}ms). "
            f"Observed {success_count} successful transactions vs enforced limit of {expected_limit}. "
            f"Status distribution: 2xx={success_count}, 4xx/Rejections={len(rejections)}."
        )

        return {
            "is_race_condition": is_vulnerable,
            "success_count": success_count,
            "expected_limit": expected_limit,
            "jitter_ms": jitter_ms,
            "proof": proof_summary,
            "status_codes": [r[0] for r in valid_responses],
        }
