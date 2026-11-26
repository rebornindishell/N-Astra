import json
import logging
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional
from config import config

logger = logging.getLogger("ai_asset_discovery.tools.ffuf")

# Curated Enterprise, SecLists, and Dirsearch Content Discovery Wordlist
DEFAULT_WORDLIST = [
    ".env", ".git/config", ".git/HEAD", ".gitignore", "admin", "admin/", "administrator",
    "api", "api-docs", "api/docs", "api/openapi.json", "api/swagger.json", "api/v1",
    "api/v2", "api/v3", "appsettings.json", "actuator", "actuator/beans", "actuator/env",
    "actuator/health", "actuator/info", "actuator/metrics", "adminer", "altair", "auth",
    "backup", "backup.db", "backup.sql", "backup.tar.gz", "backup.zip", "bak", "cert.pem",
    "config", "config.inc.php", "config.json", "config.php", "console", "dashboard",
    "database.sql", "db.sql", "db.sqlite", "debug", "dev", "docker-compose.yml", "docs",
    "documentation", "dump.rdb", "dump.sql", "export.csv", "graphiql", "graphql", "health",
    "healthz", "id_rsa", "internal", "intranet", "jwt", "kibana", "login", "metrics",
    "oauth", "openapi", "openapi.json", "openapi.yaml", "pgadmin", "phpinfo.php",
    "phpmyadmin", "playground", "portal", "private", "private.key", "profile", "register",
    "reset-password", "rest", "restapi", "robots.txt", "server-status", "server.key",
    "services", "settings", "setup.php", "sitemap.xml", "staging", "status", "swagger",
    "swagger-ui", "swagger-ui.html", "swagger.json", "swagger.yaml", "swagger/index.html",
    "swagger/properties.json", "swagger/v1/swagger.json", "test", "token", "trace",
    "upload", "uploads", "users.json", "v1/api-docs", "v1/swagger.json", "v2/api-docs",
    "v2/swagger.json", "vulnerabilities", "web.config", "wp-config.php", "wp-config.php.bak",
    "wp-login.php"
]



def run_ffuf_content_discovery(
    target_url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 30,
    proxy: Optional[str] = None,
) -> List[str]:
    """
    Run ffuf for high-speed unlinked endpoint and backup file discovery.
    Returns list of newly discovered live endpoints.
    """
    ffuf_bin = config.ffuf_path
    if not ffuf_bin or not Path(ffuf_bin).exists():
        logger.debug(f"ffuf not found at '{ffuf_bin}'. Skipping ffuf discovery.")
        return []

    from urllib.parse import urlparse
    parsed = urlparse(target_url)
    path = parsed.path
    if path and "." in path.split("/")[-1]:
        # Target url is a file endpoint (e.g. /dvwa/index.php). Fuzz relative to parent dir /dvwa/
        dir_path = path.rsplit("/", 1)[0].rstrip("/")
        clean_base = f"{parsed.scheme}://{parsed.netloc}{dir_path}"
    else:
        clean_base = target_url.rstrip("/")

    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as w_file:
        w_file.write("\n".join(DEFAULT_WORDLIST) + "\n")
        wordlist_path = w_file.name

    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".json") as out_file:
        output_json = out_file.name

    fuzz_target = f"{clean_base}/FUZZ"

    cmd = [
        ffuf_bin,
        "-u", fuzz_target,
        "-w", wordlist_path,
        "-o", output_json,
        "-of", "json",
        "-s",
        "-mc", "200,204,301,302,307,401,403",
        "-t", "10",
        "-timeout", "3",
    ]

    effective_proxy = proxy or getattr(config, "proxy", None)
    if effective_proxy:
        p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
        cmd.extend(["-x", p_url])

    if headers:
        for k, v in headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

    sub_env = dict(os.environ)
    if effective_proxy:
        p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
        sub_env["HTTP_PROXY"] = p_url
        sub_env["HTTPS_PROXY"] = p_url
        sub_env["ALL_PROXY"] = p_url
        if "NO_PROXY" in sub_env:
            del sub_env["NO_PROXY"]

    discovered_urls: List[str] = []

    try:
        logger.info(f"[*] Running ffuf content discovery on {clean_base} (proxy: {effective_proxy or 'direct'})...")
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            shell=False,
            env=sub_env,
        )

        out_path = Path(output_json)
        if out_path.exists() and out_path.stat().st_size > 0:
            try:
                data = json.loads(out_path.read_text(encoding="utf-8"))
                for result in data.get("results", []):
                    u = result.get("url")
                    if u and u not in discovered_urls:
                        discovered_urls.append(u)
                if discovered_urls:
                    logger.info(f"[+] ffuf discovered {len(discovered_urls)} unlinked paths on {clean_base}!")
            except Exception as parse_err:
                logger.debug(f"ffuf JSON parse error: {parse_err}")

    except subprocess.TimeoutExpired:
        logger.warning(f"ffuf timed out on {clean_base}")
    except Exception as exc:
        logger.warning(f"ffuf execution error: {exc}")
    finally:
        try:
            Path(wordlist_path).unlink(missing_ok=True)
            Path(output_json).unlink(missing_ok=True)
        except Exception:
            pass

    return discovered_urls
