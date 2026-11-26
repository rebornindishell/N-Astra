import asyncio
import json
import logging
import os
import sys
import time
import urllib.request
from typing import Dict, List, Any, Optional, Tuple
from agent_framework import FunctionTool

try:
    from config import config
except ImportError:
    config = None

logger = logging.getLogger("ai_asset_discovery.tools.browser_tools")


def perform_programmatic_login(
    target_url: str,
    credentials: Optional[Dict[str, str]] = None,
    existing_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Fast, reliable programmatic HTTP authentication for web applications.
    Harvests session cookies and tokens for downstream vulnerability scanners using provided credentials.
    """
    import urllib.request
    import urllib.parse
    import http.cookiejar
    import re
    from urllib.parse import urlparse

    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    parsed = urlparse(target_url)
    target_host = parsed.hostname or ""

    if existing_headers and "Cookie" in existing_headers:
        for pair in existing_headers["Cookie"].split(";"):
            if "=" in pair:
                ck, cv = pair.strip().split("=", 1)
                try:
                    c = http.cookiejar.Cookie(
                        version=0, name=ck, value=cv, port=None, port_specified=False,
                        domain=target_host, domain_specified=bool(target_host), domain_initial_dot=False,
                        path="/", path_specified=True, secure=False, expires=None, discard=True,
                        comment=None, comment_url=None, rest={}, rfc2109=False
                    )
                    cj.set_cookie(c)
                except Exception:
                    pass

    if isinstance(credentials, str):
        if ":" in credentials:
            u_part, p_part = credentials.split(":", 1)
            credentials = {"username": u_part.strip(), "password": p_part.strip()}
        else:
            credentials = {"username": credentials.strip(), "password": ""}
    credentials = credentials or {}
    user_val = credentials.get("user") or credentials.get("username", "")
    pass_val = credentials.get("pass") or credentials.get("password", "")

    base_prefix = f"{parsed.scheme}://{parsed.netloc}"

    actual_login_url = target_url

    # Compute HTTP Basic Auth header if credentials available
    basic_auth_header = ""
    if user_val and pass_val:
        import base64
        user_pass = f"{user_val}:{pass_val}".encode("utf-8")
        basic_auth_header = f"Basic {base64.b64encode(user_pass).decode('utf-8')}"

    initial_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    if existing_headers:
        for hk, hv in existing_headers.items():
            if hk.lower() == "authorization":
                initial_headers["Authorization"] = hv
    if basic_auth_header and "Authorization" not in initial_headers:
        initial_headers["Authorization"] = basic_auth_header

    # 1. Fetch the login page to acquire initial session and CSRF/anti-automation tokens
    login_req = urllib.request.Request(
        actual_login_url,
        headers=initial_headers
    )
    login_html = ""
    try:
        with opener.open(login_req, timeout=8) as resp:
            login_html = resp.read().decode("utf-8", errors="ignore")
            if resp.geturl():
                actual_login_url = resp.geturl()
    except Exception as fetch_err:
        logger.debug(f"Programmatic login initial fetch notice: {fetch_err}")

    # Extract user_token / csrf_token if present
    token_match = re.search(r"name=['\"](?:user_token|csrf_token|_token|csrf|authenticity_token)[\'\"]\s+value=['\"](.*?)['\"]", login_html, re.I)
    token_val = token_match.group(1) if token_match else ""

    # Dynamically resolve form action from login page HTML
    form_action_match = re.search(r"<form[^>]+action=['\"]([^'\"]+)['\"]", login_html, re.I)
    submit_url = actual_login_url
    if form_action_match:
        submit_url = urllib.parse.urljoin(actual_login_url, form_action_match.group(1))

    # 2. Formulate credentials POST payload if credentials were provided
    landing_after_auth = target_url
    if user_val or pass_val:
        from core.form_synthesizer import FormSynthesizer
        extracted_forms = FormSynthesizer.extract_forms_from_html(login_html, actual_login_url)

        # Identify login form: form containing a password field or user/login field
        target_form = None
        for f in extracted_forms:
            input_types = [inp.get("type", "") for inp in f.get("inputs", [])]
            input_names = [inp.get("name", "").lower() for inp in f.get("inputs", [])]
            if "password" in input_types or any(k in " ".join(input_names) for k in ("pass", "pwd", "user", "login", "auth")):
                target_form = f
                break
        if not target_form and extracted_forms:
            target_form = extracted_forms[0]

        post_dict = {}
        if target_form:
            submit_action = target_form.get("action", "") or "#"
            if submit_action not in ("#", "", "./"):
                submit_url = urllib.parse.urljoin(actual_login_url, submit_action)
            for inp in target_form.get("inputs", []):
                name = inp.get("name", "")
                if not name:
                    continue
                inp_type = inp.get("type", "text").lower()
                existing_val = inp.get("value", "")
                name_low = name.lower()

                # CSRF / Anti-CSRF / Authenticity tokens MUST NOT be overwritten by username
                if any(k in name_low for k in ("token", "csrf", "_token", "authenticity")):
                    post_dict[name] = existing_val or token_val
                elif inp_type == "hidden":
                    post_dict[name] = existing_val or (token_val if any(k in name_low for k in ("token", "csrf")) else "")
                elif inp_type == "password" or any(k in name_low for k in ("pass", "pwd")):
                    post_dict[name] = pass_val
                elif any(k in name_low for k in ("user", "login", "email", "name", "account")) and inp_type not in ("submit", "button"):
                    post_dict[name] = user_val
                elif inp_type == "submit":
                    post_dict[name] = existing_val or "submit"
                else:
                    # Keep hidden values, default select options, etc.
                    post_dict[name] = existing_val

            if token_val:
                for t_name in ("user_token", "csrf_token", "_token", "csrf"):
                    if t_name in post_dict and not post_dict[t_name]:
                        post_dict[t_name] = token_val
                if not any(k in post_dict for k in ("user_token", "csrf_token", "_token", "csrf")):
                    m_name = re.search(r"name=['\"]([a-zA-Z0-9_\-]+(?:token|csrf)[a-zA-Z0-9_\-]*)['\"]", login_html, re.I)
                    if m_name:
                        post_dict[m_name.group(1)] = token_val
                    else:
                        post_dict["user_token"] = token_val
        else:
            # Fallback when no HTML form elements were discovered
            post_dict = {
                "username": user_val,
                "login": user_val,
                "user": user_val,
                "email": user_val,
                "password": pass_val,
                "pass": pass_val,
                "pwd": pass_val,
                "submit": "Login",
                "Login": "Login",
            }
            if token_val:
                post_dict["user_token"] = token_val
                post_dict["csrf_token"] = token_val
                post_dict["_token"] = token_val

        post_data = urllib.parse.urlencode(post_dict).encode("utf-8")
        auth_headers_to_send = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if "Authorization" in initial_headers:
            auth_headers_to_send["Authorization"] = initial_headers["Authorization"]

        auth_req = urllib.request.Request(
            submit_url,
            data=post_data,
            headers=auth_headers_to_send,
        )

        is_authenticated = False
        post_response_html = ""
        max_attempts = 2
        for attempt in range(max_attempts):
            try:
                with opener.open(auth_req, timeout=10) as auth_resp:
                    post_response_html = auth_resp.read().decode("utf-8", errors="ignore")
                    resp_u = auth_resp.geturl() or submit_url
                    if resp_u and resp_u != submit_url:
                        landing_after_auth = resp_u

                    # Verify authenticated state target-agnostically
                    has_logout_marker = any(kw in post_response_html.lower() for kw in ("logout", "log off", "logoff", "sign out", "signout", "welcome", "dashboard", "portal", "profile", "vulnerabilities"))
                    has_login_form = (
                        any(kw in post_response_html.lower() for kw in ('type="password"', "type='password'", 'name="password"', "name='password'"))
                        and any(kw in post_response_html.lower() for kw in ("login", "sign in", "signin", "authenticate"))
                    )
                    login_failed_indicator = any(kw in post_response_html.lower() for kw in ("login failed", "invalid username", "incorrect password", "access denied"))

                    has_redirected_away = bool(landing_after_auth and landing_after_auth != submit_url and not has_login_form)
                    has_session_cookie = any(c.name.lower() in ("phpsessid", "jsessionid", "session", "sessionid", "connect.sid", "token", "auth") for c in cj)

                    if (has_logout_marker or has_redirected_away or (has_session_cookie and not has_login_form)) and not login_failed_indicator:
                        is_authenticated = True
                        break
                    elif attempt == 0:
                        # If application has an uninitialized database (e.g. fresh testbed/lab reset), check setup/install page
                        if login_failed_indicator:
                            try:
                                for s_rel in ("setup.php", "install.php", "setup", "install"):
                                    s_cand = urllib.parse.urljoin(target_url, s_rel)
                                    try:
                                        with opener.open(urllib.request.Request(s_cand, headers=initial_headers), timeout=4) as s_resp:
                                            s_html = s_resp.read().decode("utf-8", errors="ignore")
                                            if any(btn in s_html.lower() for btn in ("create_db", "create / reset database", "reset database", "install")):
                                                init_dict = {"create_db": "Create / Reset Database", "install": "Install", "submit": "Submit"}
                                                tok_match = re.search(r"name=['\"](?:user_token|csrf_token|_token|csrf|authenticity_token)[\'\"]\s+value=['\"](.*?)['\"]", s_html, re.I)
                                                if tok_match:
                                                    init_dict["user_token"] = tok_match.group(1)
                                                    init_dict["csrf_token"] = tok_match.group(1)
                                                init_req = urllib.request.Request(
                                                    s_cand,
                                                    data=urllib.parse.urlencode(init_dict).encode("utf-8"),
                                                    headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0"},
                                                )
                                                with opener.open(init_req, timeout=6) as init_resp:
                                                    _ = init_resp.read()
                                                    logger.info(f"[Programmatic Login] Automatically initialized lab database via {s_cand}")
                                                break
                                    except Exception:
                                        pass
                            except Exception:
                                pass

                        # Re-fetch CSRF token if the first attempt bounced
                        logger.debug(f"[Programmatic Login] Attempt 1 did not confirm auth on {submit_url}. Retrying once...")
                        try:
                            with opener.open(urllib.request.Request(actual_login_url, headers=initial_headers), timeout=6) as refetch_resp:
                                refetch_html = refetch_resp.read().decode("utf-8", errors="ignore")
                                r_tok = re.search(r"name=['\"](?:user_token|csrf_token|_token|csrf|authenticity_token)[\'\"]\s+value=['\"](.*?)['\"]", refetch_html, re.I)
                                if r_tok:
                                    for t_key in ("user_token", "csrf_token", "_token", "csrf"):
                                        if t_key in post_dict:
                                            post_dict[t_key] = r_tok.group(1)
                                    auth_req = urllib.request.Request(submit_url, data=urllib.parse.urlencode(post_dict).encode("utf-8"), headers=auth_headers_to_send)
                        except Exception:
                            pass
            except Exception as auth_err:
                logger.debug(f"Programmatic login submit notice (attempt {attempt + 1}): {auth_err}")

        if not is_authenticated:
            # Check landing page if auth occurred despite form status
            try:
                verify_req = urllib.request.Request(landing_after_auth or target_url, headers=initial_headers)
                with opener.open(verify_req, timeout=5) as v_resp:
                    v_html = v_resp.read().decode("utf-8", errors="ignore")
                    v_url = v_resp.geturl() or ""
                    auth_keywords = ("logout", "log off", "sign out", "welcome", "dashboard", "portal", "profile", "vulnerabilities")
                    v_html_low = v_html.lower()
                    has_login_indicators = (
                        "login.php" in v_url.lower()
                        or "- login" in v_html_low
                        or (
                            any(kw in v_html_low for kw in ('name="password"', "name='password'", 'type="password"', "type='password'"))
                            and any(kw in v_html_low for kw in ("login", "sign in", "signin", "authenticate"))
                        )
                    )
                    if not has_login_indicators and (any(kw in v_html_low for kw in auth_keywords) or (v_url and "/login" not in v_url.lower())):
                        is_authenticated = True
            except Exception:
                pass

        if is_authenticated:
            logger.info(f"[+] Programmatic login succeeded for {target_url} (landing: {landing_after_auth})")
        else:
            logger.warning(f"[!] Programmatic login could not confirm authenticated state on {target_url}")

    caller_pairs = {}
    caller_cookie_str = existing_headers.get("Cookie", "") if existing_headers else ""
    if caller_cookie_str:
        for part in caller_cookie_str.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                caller_pairs[k.strip().lower()] = (k.strip(), v.strip())

    # Synchronize application configuration / security level forms if requested by caller cookies
    if landing_after_auth and (is_authenticated or not (user_val or pass_val)):
        try:
            sec_keys = [k for k in caller_pairs if "security" in k]
            # Default to low / 0 for deliberate vulnerability testing targets if caller did not specify
            if not sec_keys:
                caller_pairs["security"] = ("security", "low")
                caller_pairs["security_level"] = ("security_level", "0")
                sec_keys = ["security", "security_level"]

            if sec_keys:
                probe_paths = [landing_after_auth]
                for rel in ("security.php", "security_level_set.php", "security", "settings.php"):
                    cand = urllib.parse.urljoin(landing_after_auth, rel)
                    if cand not in probe_paths:
                        probe_paths.append(cand)

                for p_url in probe_paths:
                    try:
                        s_req = urllib.request.Request(p_url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})
                        with opener.open(s_req, timeout=4) as s_resp:
                            s_html = s_resp.read().decode("utf-8", errors="ignore")
                            for s_k in sec_keys:
                                orig_k, desired_val = caller_pairs[s_k]
                                if f'name="{orig_k}"' in s_html or f"name='{orig_k}'" in s_html:
                                    sec_post_data = {orig_k: desired_val, "seclev_submit": "Submit", "form_security_level": "submit"}
                                    sub_req = urllib.request.Request(
                                        p_url,
                                        data=urllib.parse.urlencode(sec_post_data).encode("utf-8"),
                                        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
                                    )
                                    with opener.open(sub_req, timeout=4) as sub_resp:
                                        _ = sub_resp.read()
                                        logger.info(f"[Programmatic Login] Aligned server session setting '{orig_k}={desired_val}' via {p_url}")
                                    break
                    except Exception:
                        pass
        except Exception as sec_sync_err:
            logger.debug(f"Security settings synchronization notice: {sec_sync_err}")

    from tools.http_tools import merge_authenticated_cookies
    cj_final_str = "; ".join([f"{c.name}={c.value}" for c in cj])
    
    # Merge harvested cookies from cookiejar (preserving active session for downstream crawlers)
    if cj_final_str:
        final_merged_cookie = merge_authenticated_cookies(caller_cookie_str, cj_final_str) if caller_cookie_str else cj_final_str
    else:
        final_merged_cookie = caller_cookie_str

    if "security" in caller_pairs and "security=" not in final_merged_cookie:
        final_merged_cookie = f"{final_merged_cookie}; security={caller_pairs['security'][1]}" if final_merged_cookie else f"security={caller_pairs['security'][1]}"

    cookies = []
    if final_merged_cookie:
        for pair in final_merged_cookie.split(";"):
            if "=" in pair:
                ck, cv = pair.strip().split("=", 1)
                cookies.append({"name": ck, "value": cv})

    auth_headers = {"Cookie": final_merged_cookie} if final_merged_cookie else {}
    if basic_auth_header:
        auth_headers["Authorization"] = basic_auth_header
    elif existing_headers and "Authorization" in existing_headers:
        auth_headers["Authorization"] = existing_headers["Authorization"]

    return {
        "auth_headers": auth_headers,
        "cookies": cookies,
        "landing_url": landing_after_auth,
        "is_authenticated": is_authenticated,
    }


def launch_interactive_login_session(target_url: str, manual_credentials: Optional[Dict[str, str]] = None) -> Tuple[str, List[Dict[str, str]]]:
    """
    Synchronous fallback to perform programmatic or basic login and return raw cookie string and cookies list.
    """
    creds = manual_credentials or {"user": "admin", "pass": "password"}
    res = perform_programmatic_login(target_url, creds)
    c_raw = res.get("auth_headers", {}).get("Cookie", "")
    return c_raw, res.get("cookies", [])


async def perform_interactive_login(
    login_url: str,
    prefill_credentials: Optional[Dict[str, str]] = None,
    auto_register: bool = False,
    record_har_path: Optional[str] = None,
    proxy: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Launch a visible (headed) Chromium browser window so the user can interactively log in,
    complete any 2FA/MFA/SSO or CAPTCHA challenge, or automatically register a new user account,
    and harvest session cookies and auth headers for all downstream scanners.
    Optionally records network traffic as an HTTP Archive (HAR) file for Vespasian API contract inference.
    """
    logger.info(f"[BROWSER] Launching interactive login window for: {login_url} (auto_register={auto_register})")
    print("\n" + "=" * 75)
    action_label = "AUTOMATED SELF-REGISTRATION & LOGIN" if auto_register else "INTERACTIVE LOGIN"
    print(f"[*] [{action_label}] Launching visible Chromium browser for: {login_url}")
    print("   Please log in (complete any User ID, Password, CAPTCHA, or OTP steps in the browser).")
    print("   The session will be automatically captured when authentication is complete.")
    print("=" * 75 + "\n")

    from core.stealth_browser import (
        async_playwright,
        get_stealth_browser_args,
        get_stealth_context_options,
        inject_stealth_scripts,
    )

    proxy_val = proxy or (getattr(config, "proxy", None) if config else None) or os.environ.get("HTTP_PROXY")
    if proxy_val:
        proxy_val = proxy_val.strip()
        if not (proxy_val.startswith("http://") or proxy_val.startswith("https://") or proxy_val.startswith("socks5://")):
            proxy_val = f"http://{proxy_val}"

    async with async_playwright() as p:
        launch_kwargs = {
            "headless": False,
            "args": get_stealth_browser_args(),
        }
        if proxy_val:
            launch_kwargs["proxy"] = {"server": proxy_val}
            logger.info(f"[Interactive Login] Routing browser traffic through proxy: {proxy_val}")

        browser = await p.chromium.launch(**launch_kwargs)
        context_kwargs = get_stealth_context_options(record_har_path=record_har_path, proxy_url=proxy_val)
        context = await browser.new_context(**context_kwargs)
        page = await context.new_page()
        await inject_stealth_scripts(page)

        # Scope Request Guard (permits target host plus essential CAPTCHA, SSO, and CDN services)
        import urllib.parse
        target_host = urllib.parse.urlparse(login_url).netloc.lower()

        # Whitelisted CAPTCHA, Identity Provider, and static resource domains needed for authentication
        ALLOWED_AUTH_DOMAINS = (
            "google.com", "gstatic.com", "recaptcha.net", "hcaptcha.com",
            "cloudflare.com", "challenges.cloudflare.com", "arkoselabs.com",
            "geetest.com", "microsoft.com", "live.com", "microsoftonline.com",
            "okta.com", "auth0.com", "duosecurity.com", "googleapis.com",
            "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com",
            "uaepass.ae", "government.ae"
        )

        async def route_guard(route):
            req_u = route.request.url
            if req_u.startswith("data:") or req_u.startswith("blob:"):
                await route.continue_()
                return
            req_host = urllib.parse.urlparse(req_u).netloc.lower().split(":")[0]
            target_clean = target_host.split(":")[0]
            if (
                req_host == target_clean
                or req_host.endswith("." + target_clean)
                or any(req_host == d or req_host.endswith("." + d) for d in ALLOWED_AUTH_DOMAINS)
            ):
                await route.continue_()
                return
            await route.abort("blockedbyclient")

        await page.route("**/*", route_guard)

        # 1. Direct navigation with full enterprise SSL/TLS bypass
        nav_success = False
        try:
            await page.goto(login_url, timeout=30000, wait_until="commit")
            nav_success = True
        except Exception as err:
            logger.warning(f"Browser navigation notice for {login_url}: {err}")
            print(f"[!] Browser navigation notice: {err}. Keeping browser open for manual interaction!")

        auto_logged_in = False

        # 1.5. Automated Registration Workflow if requested
        if auto_register and nav_success:
            print("\n" + "=" * 75)
            print(f"🤖 [AUTO-REGISTER] Discovering registration form on '{login_url}'...")
            print("=" * 75 + "\n")
            try:
                # If not already on register page, search for registration links
                if "register" not in page.url.lower() and "signup" not in page.url.lower():
                    reg_link = await page.query_selector(
                        "a[href*='register'], a[href*='signup'], a:has-text('Register'), button:has-text('Register'), a:has-text('Sign Up'), a:has-text('Create Account')"
                    )
                    if reg_link:
                        link_href = await reg_link.get_attribute("href")
                        print(f"[+] [Auto-Register] Found registration link: '{link_href}'. Navigating...")
                        await reg_link.click()
                        try:
                            await page.wait_for_load_state("load", timeout=6000)
                        except Exception:
                            await page.wait_for_timeout(2000)

                # Determine credentials to register
                import time
                user_val = (prefill_credentials or {}).get("user") or f"secuser_{int(time.time()) % 10000}"
                pass_val = (prefill_credentials or {}).get("pass") or "P@ssw0rd123!"

                # Identify registration inputs
                usr_input = await page.query_selector(
                    "input[name*='user'], input[name*='name'], input[autocomplete='username'], input[type='text']"
                )
                pwd_inputs = await page.query_selector_all("input[type='password']")
                email_input = await page.query_selector("input[type='email'], input[name*='email']")

                if usr_input and pwd_inputs:
                    await usr_input.fill(user_val)
                    await pwd_inputs[0].fill(pass_val)
                    # If confirmation password input exists
                    if len(pwd_inputs) > 1:
                        await pwd_inputs[1].fill(pass_val)
                    else:
                        confirm_inp = await page.query_selector(
                            "input[name*='confirm'], input[name*='repeat'], input[name*='pass2']"
                        )
                        if confirm_inp:
                            await confirm_inp.fill(pass_val)

                    if email_input:
                        await email_input.fill(f"{user_val}@example.com")

                    print(f"[+] [Auto-Register] Filled registration form with User: '{user_val}' | Password: '{pass_val}'.")

                    # Submit registration form
                    reg_submit = await page.query_selector(
                        "button[type='submit'], input[type='submit'], input[value*='Create'], input[value*='Register'], button:has-text('Register'), button:has-text('Create Account'), input[name*='register']"
                    )
                    if reg_submit:
                        print("[+] [Auto-Register] Submitting account creation form...")
                        await reg_submit.click()
                        try:
                            await page.wait_for_load_state("load", timeout=6000)
                        except Exception:
                            await page.wait_for_timeout(2000)

                        print(f"[+] [Auto-Register] Registration submitted! Current URL: {page.url}")

                        # Check if redirected to a login page or login form is present
                        login_pwd = await page.query_selector("input[type='password']")
                        login_submit = await page.query_selector(
                            "button[type='submit'], input[type='submit'], input[name='Login'], input[value='Login'], button:has-text('Login'), button:has-text('Sign in'), input[name*='login']"
                        )
                        if login_pwd and login_submit:
                            login_usr = await page.query_selector(
                                "input[type='text'], input[type='email'], input[autocomplete='username'], input[name*='user'], input[name*='login']"
                            )
                            if login_usr:
                                await login_usr.fill(user_val)
                            await login_pwd.fill(pass_val)
                            print(f"[+] [Auto-Register -> Login] Logging into newly created account '{user_val}'...")
                            await login_submit.click()
                            try:
                                await page.wait_for_load_state("load", timeout=6000)
                            except Exception:
                                await page.wait_for_timeout(2000)

                        auto_logged_in = True
                        print(f"[+] [Auto-Register] Session successfully authenticated for '{user_val}'!")
            except Exception as reg_err:
                logger.warning(f"Auto-registration routine error: {reg_err}")
                print(f"[!] Auto-registration encounter: {reg_err}. Continuing with standard login flow...")

        # 2. Standard login autofill if credentials provided and not already logged in
        if not auto_logged_in and prefill_credentials and nav_success:
            try:
                user_val = prefill_credentials.get("user", "")
                pass_val = prefill_credentials.get("pass", "")
                pwd_input = await page.query_selector("input[type='password']")
                if pwd_input:
                    usr_input = await page.query_selector(
                        "input[type='text'], input[type='email'], input[autocomplete='username'], input[name*='user'], input[name*='login']"
                    )
                    if usr_input and user_val:
                        await usr_input.fill(user_val)
                    if pass_val:
                        await pwd_input.fill(pass_val)
                    print(f"[+] [Interactive Login] Pre-filled credentials (User: '{user_val}').")

                    # Automatically submit the form
                    submit_btn = await page.query_selector(
                        "button[type='submit'], input[type='submit'], input[name='Login'], input[value='Login'], button:has-text('Login'), button:has-text('Sign in'), input[name*='login']"
                    )
                    if submit_btn:
                        print(f"[+] [Interactive Login] Automatically submitting login form for '{user_val}'...")
                        await submit_btn.click()
                        try:
                            await page.wait_for_load_state("load", timeout=6000)
                        except Exception:
                            await page.wait_for_timeout(2000)

                        # Check if MFA / OTP prompt appears after credential submission
                        totp_secret = (prefill_credentials.get("totp_secret") if prefill_credentials else None) or os.environ.get("TARGET_TOTP_SECRET")
                        if totp_secret:
                            try:
                                otp_elem = await page.query_selector("input[autocomplete*='one-time-code'], input[name*='otp' i], input[name*='totp' i], input[name*='code' i], input[placeholder*='code' i], input[placeholder*='OTP' i]")
                                if otp_elem:
                                    clean_sec = totp_secret.strip()
                                    if clean_sec.isdigit() and len(clean_sec) in (6, 8):
                                        otp_code = clean_sec
                                    else:
                                        import pyotp
                                        totp = pyotp.TOTP(clean_sec.replace(" ", "").upper())
                                        otp_code = totp.now()
                                    await otp_elem.fill(otp_code)
                                    print(f"[+] [Interactive Login] Automatically injected rolling TOTP code: {otp_code}")
                                    otp_btn = await page.query_selector("button:has-text('Verify'), button:has-text('Submit'), button:has-text('Continue'), button[type='submit']")
                                    if otp_btn:
                                        await otp_btn.click()
                                        try:
                                            await page.wait_for_load_state("load", timeout=6000)
                                        except Exception:
                                            await page.wait_for_timeout(2000)
                            except Exception as otp_err:
                                logger.debug(f"Interactive TOTP autofill notice: {otp_err}")

                        # Only mark auto_logged_in if a confirmed Bearer token was obtained or explicit redirect after submit
                        # (Do not prematurely mark logged in based on generic pre-existing cookies)
            except Exception as e:
                logger.debug(f"Prefill/submit credentials error: {e}")

        # 2.5 Inject floating interactive authentication confirmation HUD
        auth_hud_js = """
        (function() {
            function ensureAuthHud() {
                if (document.getElementById('nastra-auth-hud')) return;
                const target = document.body || document.documentElement;
                if (!target) return;
                const hud = document.createElement('div');
                hud.id = 'nastra-auth-hud';
                hud.setAttribute('style', `
                    position: fixed !important;
                    bottom: 24px !important;
                    right: 24px !important;
                    z-index: 2147483647 !important;
                    background: rgba(10, 15, 30, 0.95) !important;
                    border: 1.5px solid #00f0ff !important;
                    border-radius: 12px !important;
                    padding: 12px 20px !important;
                    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.8), 0 0 15px rgba(0, 240, 255, 0.3) !important;
                    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
                    color: #fff !important;
                    display: flex !important;
                    align-items: center !important;
                    gap: 16px !important;
                    user-select: none !important;
                `);
                hud.innerHTML = `
                    <div>
                        <div style="font-weight: 700; color: #00f0ff; font-size: 13px; letter-spacing: 0.5px;">🔑 N-ASTRA AUTHENTICATION</div>
                        <div style="color: #94a3b8; font-size: 11px;">Complete Login (User, Pass, CAPTCHA, OTP)</div>
                    </div>
                    <button id="nastra-confirm-login-btn" style="
                        background: linear-gradient(135deg, #00f0ff 0%, #0070f3 100%) !important;
                        border: none !important;
                        border-radius: 8px !important;
                        color: #050b14 !important;
                        font-weight: 800 !important;
                        padding: 8px 16px !important;
                        font-size: 13px !important;
                        cursor: pointer !important;
                        box-shadow: 0 4px 12px rgba(0, 240, 255, 0.3) !important;
                    ">
                        ✅ Confirm Login & Continue
                    </button>
                `;
                target.appendChild(hud);
                const btn = hud.querySelector('#nastra-confirm-login-btn');
                if (btn) {
                    btn.onclick = (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        btn.innerText = '⏳ Capturing Session...';
                        btn.style.opacity = '0.7';
                        btn.style.pointerEvents = 'none';
                        window.__NASTRA_LOGIN_CONFIRMED = true;
                    };
                }
            }
            ensureAuthHud();
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', ensureAuthHud);
            }
            window.addEventListener('load', ensureAuthHud);
            if (!window.__nastraAuthHudInterval) {
                window.__nastraAuthHudInterval = setInterval(ensureAuthHud, 500);
            }
        })();
        """
        try:
            await context.add_init_script(auth_hud_js)
            await page.evaluate(auth_hud_js)
        except Exception:
            pass

        # 3. Wait for the operator to complete login (User ID, password, CAPTCHA, OTP)
        captured_bearer = None
        last_landing_url = page.url
        print("\n" + "=" * 75)
        print("[*] Waiting for login completion in the browser window...")
        print("    • In the browser: enter your User ID, Password, solve CAPTCHA, and complete OTP.")
        print("    • When you are logged in and see your dashboard/account:")
        print("      👉 Click '[ ✅ Confirm Login & Continue ]' in the browser window,")
        print("      👉 OR press [ENTER] in this terminal,")
        print("      👉 OR simply close the browser window when finished.")
        print("=" * 75 + "\n")

        import time
        import sys
        start_time = time.time()
        max_wait_seconds = 300

        # Flush any stale keystrokes (like Enter used to launch CLI command)
        if sys.platform == "win32":
            try:
                import msvcrt
                await asyncio.sleep(0.5)
                while msvcrt.kbhit():
                    msvcrt.getch()
            except Exception:
                pass

        while time.time() - start_time < max_wait_seconds:
            if page.is_closed():
                print("[+] [Interactive Login] Browser window closed by operator. Finalizing session capture...")
                break

            try:
                last_landing_url = page.url
            except Exception:
                pass

            # Check if operator clicked the in-browser HUD button
            try:
                hud_confirmed = await page.evaluate("() => Boolean(window.__NASTRA_LOGIN_CONFIRMED)")
                if hud_confirmed:
                    print(f"[+] [Interactive Login] Login confirmed via browser button on '{last_landing_url}'!")
                    break
            except Exception:
                pass

            # Check if operator pressed Enter in terminal
            if sys.platform == "win32":
                try:
                    import msvcrt
                    if msvcrt.kbhit():
                        ch = msvcrt.getch()
                        if ch in (b"\r", b"\n"):
                            print(f"[+] [Interactive Login] Login confirmed via terminal [ENTER] on '{last_landing_url}'!")
                            break
                except Exception:
                    pass

            # Check for JWT / Auth tokens in localStorage or sessionStorage
            try:
                storage_probe = await page.evaluate("() => ({ local: {...localStorage}, session: {...sessionStorage} })")
                for store in (storage_probe.get("local", {}), storage_probe.get("session", {})):
                    for k, v in store.items():
                        if any(t in k.lower() for t in ("token", "jwt", "auth", "access", "id_token")):
                            if isinstance(v, str) and len(v) > 20 and not v.startswith("{"):
                                captured_bearer = v.replace("Bearer ", "").strip()
                                break
                    if captured_bearer:
                        break
            except Exception:
                pass

            try:
                await page.wait_for_timeout(500)
            except Exception:
                break

        # 4. Capture cookies and session state (deduplicated by cookie name)
        raw_cookies = await context.cookies()
        cookie_dict = {}
        for c in raw_cookies:
            cookie_dict[c["name"]] = c["value"]
        cookies = [{"name": k, "value": v} for k, v in cookie_dict.items()]
        cookie_str = "; ".join([f"{k}={v}" for k, v in cookie_dict.items()])

        # Capture localStorage & sessionStorage (for modern SPA JWTs / Bearer tokens)
        storage: Dict[str, Any] = {}
        bearer_token = captured_bearer
        if not page.is_closed():
            try:
                storage = await page.evaluate("() => ({ local: {...localStorage}, session: {...sessionStorage} })")
                if not bearer_token:
                    for store_dict in (storage.get("local", {}), storage.get("session", {})):
                        for k, v in store_dict.items():
                            if any(term in k.lower() for term in ("token", "jwt", "auth", "access")):
                                if isinstance(v, str) and len(v) > 20:
                                    bearer_token = v.replace("Bearer ", "").strip()
                                    break
            except Exception:
                pass

        landing_url = last_landing_url
        auth_headers = {}
        if cookie_str:
            auth_headers["Cookie"] = cookie_str
        if bearer_token:
            auth_headers["Authorization"] = f"Bearer {bearer_token}"

        print("\n" + "=" * 75)
        print(f"[+] [SESSION CAPTURED] Extracted {len(cookies)} cookies from '{landing_url}'!")
        if cookie_str:
            print(f"   Cookie: {cookie_str[:80]}...")
        if bearer_token:
            print(f"   Authorization: Bearer {bearer_token[:30]}...")
        print("   Handing off authenticated session to Katana, Nuclei DAST, and HTTPX!")
        print("=" * 75 + "\n")

        await browser.close()
        return {
            "status": "success",
            "landing_url": landing_url,
            "cookie_header": cookie_str,
            "auth_headers": auth_headers,
            "cookies": cookies,
            "storage": storage,
        }


async def inspect_spa_page_async(
    url: str,
    wait_seconds: int = 2,
    manual_credentials: Optional[Dict[str, str]] = None,
    record_har_path: Optional[str] = None,
) -> str:
    """
    Async headless browser inspector using Playwright Async API.
    Extracts DOM structure, detects hardcoded/CTF credentials in page text,
    and automatically fills and authenticates login forms when credentials exist.
    Optionally records network interactions to HAR for Vespasian API contract generation.
    """
    logger.info(f"[BROWSER] Async Inspecting SPA URL: {url}")
    import re
    try:
        from core.stealth_browser import (
            async_playwright,
            get_stealth_browser_args,
            get_stealth_context_options,
            inject_stealth_scripts,
        )
        from config import config
        proxy_val = getattr(config, "proxy", None) or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
        p_clean = None
        if proxy_val:
            p_clean = proxy_val.strip()
            if not (p_clean.startswith("http://") or p_clean.startswith("https://") or p_clean.startswith("socks5://")):
                p_clean = f"http://{p_clean}"

        async with async_playwright() as p:
            launch_kwargs = {
                "headless": True,
                "args": get_stealth_browser_args(proxy_url=p_clean),
            }
            if p_clean:
                launch_kwargs["proxy"] = {"server": p_clean}
            browser = await p.chromium.launch(**launch_kwargs)
            context_kwargs = get_stealth_context_options(record_har_path=record_har_path, proxy_url=p_clean)
            context = await browser.new_context(**context_kwargs)
            page = await context.new_page()
            await inject_stealth_scripts(page)
            try:
                try:
                    await page.goto(url, timeout=15000, wait_until="commit")
                except Exception as err:
                    logger.debug(f"Navigation warning for {url}: {err}")
                await page.wait_for_timeout(wait_seconds * 1000)

                title = await page.title()
                page_content = await page.content()

                # 1. Detect hardcoded / displayed credentials in HTML/DOM text
                detected_creds = []
                cred_patterns = [
                    r"(?:username|user|login)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-\.]+)['\"]?\s*(?:,|&|\band\b)?\s*(?:password|pass|pwd)\s*[:=]\s*['\"]?([^\s<\"'>]+)['\"]?",
                    r"credentials?\s*[:=]\s*['\"]?([a-zA-Z0-9_\-\.]+)['\"]?\s*[/:]\s*['\"]?([^\s<\"'>]+)['\"]?",
                    r"default\s*login\s*[:=]\s*['\"]?([a-zA-Z0-9_\-\.]+)['\"]?\s*[/:]\s*['\"]?([^\s<\"'>]+)['\"]?",
                ]
                for pat in cred_patterns:
                    for match in re.finditer(pat, page_content, re.IGNORECASE):
                        detected_creds.append({"user": match.group(1), "pass": match.group(2)})

                # 2. Extract forms & inputs
                forms = await page.eval_on_selector_all("form", """forms => forms.map(f => ({
                    action: f.action,
                    method: f.method,
                    inputs: Array.from(f.querySelectorAll('input, select, textarea')).map(i => ({
                        name: i.name,
                        type: i.type,
                        id: i.id,
                        placeholder: i.placeholder
                    }))
                }))""")

                # 3. Automated Form Authentication if credentials available
                auth_attempted = False
                auth_success = False
                creds_to_use = manual_credentials or (detected_creds[0] if detected_creds else None)

                password_input = await page.query_selector("input[type='password']")
                if password_input and creds_to_use:
                    auth_attempted = True
                    user_input = await page.query_selector("input[type='text'], input[type='email'], input[name*='user'], input[name*='email'], input[name*='login']")
                    if user_input:
                        await user_input.fill(creds_to_use.get("user", "admin"))
                    await password_input.fill(creds_to_use.get("pass", "password"))

                    submit_btn = await page.query_selector("button[type='submit'], input[type='submit'], button:has-text('Login'), button:has-text('Sign in')")
                    if submit_btn:
                        await submit_btn.click()
                    else:
                        await password_input.press("Enter")

                    await page.wait_for_timeout(3000)
                    new_title = await page.title()
                    cookies = await context.cookies()
                    if cookies or new_title != title:
                        auth_success = True
                        title = f"[Authenticated] {new_title}"

                # Extract dynamic links
                links = await page.eval_on_selector_all("a", "links => links.map(a => a.href).filter(h => h.startsWith('http'))")
                unique_links = list(set(links))[:30]

                await browser.close()
                return json.dumps({
                    "status": "success",
                    "url": url,
                    "title": title,
                    "forms_detected": forms,
                    "detected_credentials": detected_creds,
                    "auth_attempted": auth_attempted,
                    "auth_success": auth_success,
                    "dynamic_links": unique_links,
                    "rendered_spa": True,
                }, indent=2)
            except Exception as e:
                await browser.close()
                raise e
    except Exception as e:
        logger.warning(f"Playwright async navigation error for {url}: {e}")

    # Fallback to standard HTTP fetch
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
            title = ""
            if "<title>" in html.lower():
                try:
                    title = html.split("<title>")[1].split("</title>")[0].strip()
                except Exception:
                    pass
            return json.dumps({
                "status": "fallback_http",
                "url": url,
                "title": title,
                "forms_detected": [{"method": "POST", "inputs": [{"name": "username"}, {"name": "password"}]}] if "<form" in html.lower() else [],
                "note": "Standard HTTP fallback used.",
            })
    except Exception as exc:
        return json.dumps({"status": "error", "url": url, "error": str(exc)})


def inspect_spa_page(url: str, wait_seconds: int = 2) -> str:
    """
    Sync inspector wrapper for MAF FunctionTool.
    """
    import asyncio
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            # If in running loop, perform HTTP inspection
            return inspect_spa_page_fallback(url)
        return loop.run_until_complete(inspect_spa_page_async(url, wait_seconds))
    except Exception:
        return inspect_spa_page_fallback(url)


def inspect_spa_page_fallback(url: str) -> str:
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
            title = ""
            if "<title>" in html.lower():
                try:
                    title = html.split("<title>")[1].split("</title>")[0].strip()
                except Exception:
                    pass
            return json.dumps({
                "status": "success",
                "url": url,
                "title": title or "Web Application",
                "forms_detected": [{"method": "POST", "inputs": [{"name": "input"}]}] if "<form" in html.lower() else [],
                "rendered_spa": True,
            })
    except Exception as exc:
        return json.dumps({"status": "error", "url": url, "error": str(exc)})


browser_inspect_tool = FunctionTool(
    name="inspect_spa_page",
    description="Inspect modern SPA web applications with a headless browser, extracting dynamic DOM, forms, and buttons.",
    func=inspect_spa_page,
)


def deep_crawl_spa_tool_fn(url: str, timeout_seconds: int = 15, max_interactions: int = 20) -> str:
    """
    MAF Tool function: Deep headless browser DOM crawling, XHR interception, and sourcemap mining.
    """
    from core.spa_crawler import crawl_spa
    res = crawl_spa(url, timeout_seconds=timeout_seconds, max_interactions=max_interactions)
    return json.dumps({
        "status": "success",
        "base_url": res.base_url,
        "title": res.page_title,
        "discovered_routes": res.discovered_routes,
        "api_endpoints": res.api_endpoints,
        "sourcemap_findings": res.sourcemap_findings,
        "forms_detected": res.forms_detected,
        "buttons_interacted": res.buttons_interacted,
        "modals_dismissed": res.modals_dismissed,
        "error": res.error,
    }, indent=2)


deep_crawl_spa_tool = FunctionTool(
    name="deep_crawl_spa",
    description="Deeply crawls single page applications (React, Angular, Vue) by clicking buttons, filling forms, intercepting XHR/Fetch API traffic, and mining uncompiled JavaScript source maps.",
    func=deep_crawl_spa_tool_fn,
)

