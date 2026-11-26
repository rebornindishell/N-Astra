"""
core/redirect_resolver.py

Universal Terminal Redirect & Soft-404 Resolution Engine.
Resolves terminal HTTP status codes and redirect destinations through proxies,
eliminating false-positive live endpoints caused by proxy/server 302 redirects to 404.
"""

import logging
import re
import urllib.parse
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger("ai_asset_discovery.core.redirect_resolver")

# Indicators in Location header or redirect destination that signify 404 / error / block page
NOT_FOUND_REDIRECT_PATTERNS = (
    "/404",
    "/404.html",
    "/404.htm",
    "/404.aspx",
    "/404.jsp",
    "/404.php",
    "/notfound",
    "/not-found",
    "/not_found",
    "/errorpages/",
    "/error-pages/",
    "/error_pages/",
    "/errors/",
    "/default404",
    "/default-404",
    "error.aspx",
    "error.jsp",
    "error.html",
    "error.htm",
    "err404",
    "page_not_found",
    "pagenotfound",
    "resource_not_found",
    "filenotfound",
    "block_page",
    "blocked_page",
)

SOFT_404_BODY_SIGNATURES = (
    "<title>404 not found</title>",
    "<title>page not found</title>",
    "<title>error 404",
    "<title>not found</title>",
    "<h1>404 not found</h1>",
    "<h1>page not found</h1>",
    "<h2>404 not found</h2>",
    "<h2>page not found</h2>",
    "the requested url was not found",
    "the requested resource was not found",
    "the page you are looking for cannot be found",
    "the page you requested could not be found",
)


@dataclass
class TerminalResult:
    original_url: str
    is_valid: bool
    is_404_redirect: bool
    is_soft_404: bool
    initial_status: int
    terminal_status: int
    terminal_url: str
    redirect_target: Optional[str] = None
    reason: Optional[str] = None


@dataclass
class WildcardProfile:
    base_url: str
    is_wildcard_redirect: bool = False
    wildcard_location: Optional[str] = None
    wildcard_status: int = 404
    is_wildcard_200: bool = False
    wildcard_length: int = 0
    wildcard_title: Optional[str] = None
    is_path_preserving_redirect: bool = False


class RedirectResolver:
    """
    Centralized terminal redirect and soft-404 verification engine.
    Ensures proxy 302 redirects to 404/error endpoints are never misclassified as valid paths.
    """

    _wildcard_cache: Dict[str, WildcardProfile] = {}

    @classmethod
    def _get_effective_proxies(cls, proxy_url: Optional[str] = None) -> Optional[Dict[str, str]]:
        if not proxy_url:
            from config import config
            proxy_url = getattr(config, "proxy", None)
        if not proxy_url:
            return None
        p_clean = proxy_url.strip()
        if not (p_clean.startswith("http://") or p_clean.startswith("https://") or p_clean.startswith("socks5://")):
            p_clean = f"http://{p_clean}"
        return {"http": p_clean, "https": p_clean}

    @classmethod
    def is_location_404_indicator(cls, location: Optional[str]) -> bool:
        """Determines if a redirect Location points to a known 404/error destination."""
        if not location:
            return False
        loc_low = location.strip().lower()
        # Parse path if absolute URL
        if "://" in loc_low:
            try:
                loc_low = urllib.parse.urlparse(loc_low).path.lower()
            except Exception:
                pass
        return any(pat in loc_low for pat in NOT_FOUND_REDIRECT_PATTERNS)

    @classmethod
    def is_body_soft_404(cls, body: str) -> bool:
        """Determines if an HTML response body exhibits soft-404 error characteristics."""
        if not body:
            return False
        b_low = body[:4096].lower()
        return any(sig in b_low for sig in SOFT_404_BODY_SIGNATURES)

    @classmethod
    def calibrate_wildcard(
        cls,
        base_url: str,
        proxy: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 5.0,
    ) -> WildcardProfile:
        """
        Calibrates the target's baseline response to non-existent paths.
        Detects whether the target (or intermediate proxy) performs wildcard redirects or soft-404s.
        """
        parsed = urllib.parse.urlparse(base_url)
        origin_key = f"{parsed.scheme}://{parsed.netloc}"
        if origin_key in cls._wildcard_cache:
            return cls._wildcard_cache[origin_key]

        canary_token = uuid.uuid4().hex[:12]
        canary_url = f"{base_url.rstrip('/')}/__nastra_canary_404_{canary_token}__"

        proxies = cls._get_effective_proxies(proxy)
        req_hdrs = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) N-Astra RedirectResolver/2.0"}
        if headers:
            req_hdrs.update(headers)

        profile = WildcardProfile(base_url=origin_key)

        try:
            with requests.Session() as s:
                s.verify = False
                if proxies:
                    s.proxies.update(proxies)

                resp = s.get(canary_url, headers=req_hdrs, timeout=timeout, allow_redirects=False)
                profile.wildcard_status = resp.status_code

                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("Location") or resp.headers.get("location")
                    if loc:
                        profile.is_wildcard_redirect = True
                        profile.wildcard_location = loc.strip()
                        profile.wildcard_length = len(resp.content)
                        title_m = re.search(r"<title>(.*?)</title>", resp.text[:2048], re.IGNORECASE)
                        profile.wildcard_title = title_m.group(1).strip() if title_m else None
                        if canary_token in profile.wildcard_location:
                            profile.is_path_preserving_redirect = True
                        logger.info(
                            f"[RedirectResolver 🎯 Wildcard Baseline] Target {origin_key} uses Wildcard {resp.status_code} "
                            f"redirection for non-existent paths -> Location: '{loc}' (PathPreserving: {profile.is_path_preserving_redirect}, "
                            f"Length: {profile.wildcard_length}b, Title: '{profile.wildcard_title}')"
                        )
                elif resp.status_code == 200:
                    profile.is_wildcard_200 = True
                    profile.wildcard_length = len(resp.content)
                    title_m = re.search(r"<title>(.*?)</title>", resp.text[:2048], re.IGNORECASE)
                    profile.wildcard_title = title_m.group(1).strip() if title_m else None
                    logger.info(
                        f"[RedirectResolver 🎯 Wildcard Baseline] Target {origin_key} returns HTTP 200 catch-all "
                        f"for non-existent paths (Length: {profile.wildcard_length}b, Title: '{profile.wildcard_title}')"
                    )
        except Exception as exc:
            logger.debug(f"[RedirectResolver] Wildcard calibration notice for {origin_key}: {exc}")

        cls._wildcard_cache[origin_key] = profile
        return profile

    @classmethod
    def resolve_terminal_response(
        cls,
        url: str,
        proxy: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 6.0,
        max_redirects: int = 3,
    ) -> TerminalResult:
        """
        Probes a URL through the proxy, inspecting redirect hops and terminal response.
        Distinguishes legitimate application redirects from 302 redirects to 404/error pages.
        """
        proxies = cls._get_effective_proxies(proxy)
        req_hdrs = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) N-Astra RedirectResolver/2.0"}
        if headers:
            req_hdrs.update(headers)

        parsed = urllib.parse.urlparse(url)
        origin_key = f"{parsed.scheme}://{parsed.netloc}"
        wildcard_prof = cls.calibrate_wildcard(origin_key, proxy=proxy, headers=headers)

        try:
            with requests.Session() as s:
                s.verify = False
                if proxies:
                    s.proxies.update(proxies)

                # Hop 1: Probe without following redirects to capture initial status and Location
                resp_init = s.get(url, headers=req_hdrs, timeout=timeout, allow_redirects=False)
                init_status = resp_init.status_code

                if init_status not in (301, 302, 303, 307, 308):
                    # Direct response without redirection
                    is_soft_404 = (init_status == 200 and cls.is_body_soft_404(resp_init.text))
                    is_valid = (init_status != 404 and not is_soft_404 and init_status < 500)
                    reason = "Direct 404 Not Found" if init_status == 404 else ("Direct Soft-404" if is_soft_404 else None)
                    return TerminalResult(
                        original_url=url,
                        is_valid=is_valid,
                        is_404_redirect=False,
                        is_soft_404=is_soft_404,
                        initial_status=init_status,
                        terminal_status=init_status,
                        terminal_url=url,
                        reason=reason,
                    )

                # Redirection response (301, 302, 307, 308)
                loc_hdr = resp_init.headers.get("Location") or resp_init.headers.get("location") or ""
                resolved_loc = urllib.parse.urljoin(url, loc_hdr.strip()) if loc_hdr else ""

                # Check A: Does Location header explicitly point to a 404 or error page?
                if cls.is_location_404_indicator(loc_hdr):
                    logger.info(
                        f"[RedirectResolver 🚫 404 Redirect Filtered] {url} returned {init_status} redirecting "
                        f"to 404 indicator: '{loc_hdr}'"
                    )
                    return TerminalResult(
                        original_url=url,
                        is_valid=False,
                        is_404_redirect=True,
                        is_soft_404=False,
                        initial_status=init_status,
                        terminal_status=404,
                        terminal_url=resolved_loc,
                        redirect_target=loc_hdr,
                        reason=f"Location header explicitly points to 404/error page: '{loc_hdr}'",
                    )

                # Check B: Does Location match the target's calibrated wildcard 404 redirect?
                if wildcard_prof.is_wildcard_redirect and wildcard_prof.wildcard_location:
                    wc_loc_clean = wildcard_prof.wildcard_location.strip()
                    if loc_hdr.strip() == wc_loc_clean or resolved_loc == urllib.parse.urljoin(url, wc_loc_clean):
                        logger.info(
                            f"[RedirectResolver 🚫 Wildcard Redirect Filtered] {url} returned {init_status} matching "
                            f"calibrated wildcard 404 location: '{wc_loc_clean}'"
                        )
                        return TerminalResult(
                            original_url=url,
                            is_valid=False,
                            is_404_redirect=True,
                            is_soft_404=False,
                            initial_status=init_status,
                            terminal_status=404,
                            terminal_url=resolved_loc,
                            redirect_target=loc_hdr,
                            reason=f"Matches calibrated wildcard 404 redirect destination: '{wc_loc_clean}'",
                        )

                # Hop 2: Follow the redirect chain to terminal destination
                resp_final = s.get(url, headers=req_hdrs, timeout=timeout, allow_redirects=True)
                final_status = resp_final.status_code
                final_url = resp_final.url

                # Check C: Did following the redirect terminate in a 404 Not Found or error indicator URL?
                if final_status == 404 or cls.is_location_404_indicator(final_url):
                    logger.info(
                        f"[RedirectResolver 🚫 Terminal 404 Filtered] {url} returned {init_status} -> Terminal HTTP {final_status} at {final_url}"
                    )
                    return TerminalResult(
                        original_url=url,
                        is_valid=False,
                        is_404_redirect=True,
                        is_soft_404=False,
                        initial_status=init_status,
                        terminal_status=404,
                        terminal_url=final_url,
                        redirect_target=loc_hdr,
                        reason=f"Redirect chain terminated in HTTP {final_status}/error at {final_url}",
                    )

                # Check D: Terminal soft-404 detection
                if final_status == 200:
                    if cls.is_body_soft_404(resp_final.text) or (
                        wildcard_prof.is_wildcard_200
                        and abs(len(resp_final.content) - wildcard_prof.wildcard_length) < 80
                    ):
                        logger.info(
                            f"[RedirectResolver 🚫 Soft-404 Filtered] {url} returned {init_status} -> Soft-404 at {final_url}"
                        )
                        return TerminalResult(
                            original_url=url,
                            is_valid=False,
                            is_404_redirect=True,
                            is_soft_404=True,
                            initial_status=init_status,
                            terminal_status=final_status,
                            terminal_url=final_url,
                            redirect_target=loc_hdr,
                            reason="Terminal response is a soft-404 error page",
                        )

                # Valid redirect (e.g. trailing slash canonicalization or authenticated dashboard route)
                return TerminalResult(
                    original_url=url,
                    is_valid=True,
                    is_404_redirect=False,
                    is_soft_404=False,
                    initial_status=init_status,
                    terminal_status=final_status,
                    terminal_url=final_url,
                    redirect_target=loc_hdr,
                    reason=None,
                )

        except Exception as exc:
            logger.debug(f"[RedirectResolver] Probe notice for {url}: {exc}")
            # Network/timeout error: return conservative failure
            return TerminalResult(
                original_url=url,
                is_valid=False,
                is_404_redirect=False,
                is_soft_404=False,
                initial_status=0,
                terminal_status=0,
                terminal_url=url,
                reason=str(exc),
            )

    @classmethod
    def filter_valid_endpoints(
        cls,
        endpoints: List[str],
        base_url: str,
        proxy: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> List[str]:
        """
        Batch-filters a list of discovered endpoints, purging any that are 302 redirects to 404.
        """
        if not endpoints:
            return []

        wildcard_prof = cls.calibrate_wildcard(base_url, proxy=proxy, headers=headers)
        valid_list: List[str] = []

        for ep in endpoints:
            ep_str = ep.strip() if isinstance(ep, str) else ""
            if not ep_str:
                continue
            # Offline pattern check first
            p_low = urllib.parse.urlparse(ep_str).path.lower()
            if any(pat in p_low for pat in NOT_FOUND_REDIRECT_PATTERNS):
                continue

            # If target has wildcard redirect personality, probe candidate if suspicious
            if wildcard_prof.is_wildcard_redirect:
                term = cls.resolve_terminal_response(ep_str, proxy=proxy, headers=headers)
                if not term.is_valid:
                    logger.info(f"[RedirectResolver Filter] Dropped invalid endpoint {ep_str}: {term.reason}")
                    continue

            valid_list.append(ep_str)

        return valid_list
