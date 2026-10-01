import json
import logging
import ssl
import socket
from typing import List, Dict, Any, Optional
from config import config
from models.observation import BaseObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.tls_tools")


class CertificateObservation(BaseObservation):
    hostname: str
    subject_cn: Optional[str] = None
    san_domains: List[str] = []
    issuer: Optional[str] = None


def discover_tls_raw(hosts: List[str], timeout: int = 10) -> List[CertificateObservation]:
    """
    Collect TLS certificate details using tlsx binary if available, or python ssl socket fallback.
    """
    if not hosts:
        return []

    observations: List[CertificateObservation] = []

    # Check if tlsx is available in PATH
    if config.tlsx_path and config.tlsx_path != "tlsx":
        stdin_data = "\n".join(hosts) + "\n"
        cmd = [config.tlsx_path, "-json", "-silent", "-san", "-cn", "-issuer"]
        res = run_command_safe(cmd, timeout=timeout * len(hosts), stdin_input=stdin_data)
        if res.is_success and res.stdout:
            for line in res.stdout.splitlines():
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    host = data.get("host") or data.get("input") or ""
                    cn = data.get("subject_dn") or data.get("subject_cn")
                    sans = data.get("san") or []
                    issuer = data.get("issuer_dn") or data.get("issuer_cn")

                    obs = CertificateObservation(
                        target=host,
                        hostname=host,
                        source_tool="tlsx",
                        subject_cn=cn,
                        san_domains=sans,
                        issuer=issuer,
                    )
                    observations.append(obs)
                except Exception:
                    continue
            return observations

    # Python SSL fallback
    for host in hosts[:10]:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    if cert:
                        sans = [item[1] for item in cert.get("subjectAltName", []) if item[0] == "DNS"]
                        subject = dict(x[0] for x in cert.get("subject", []))
                        cn = subject.get("commonName")
                        obs = CertificateObservation(
                            target=host,
                            hostname=host,
                            source_tool="ssl_socket",
                            subject_cn=cn,
                            san_domains=sans,
                        )
                        observations.append(obs)
        except Exception:
            continue

    return observations


def discover_tls(hosts_json: str) -> str:
    """
    MAF Tool function: Discovers TLS certificate SANs and subject info for target hosts.
    """
    hosts: List[str] = []
    try:
        parsed = json.loads(hosts_json)
        hosts = [str(x) for x in parsed] if isinstance(parsed, list) else [str(hosts_json)]
    except Exception:
        hosts = [str(hosts_json)]

    obs = discover_tls_raw(hosts)
    return json.dumps([o.model_dump() for o in obs])
