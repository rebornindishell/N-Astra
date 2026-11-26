"""
Fleet-Wide Dual-Plane Benchmark Sweep:
Runs LogicAuditor.run_audit() with qwen4-max and all precision fixes across:
- OWASP Juice Shop (:3000)
- OWASP crAPI (:8888, dual-persona)
- DVWA (:8091)
- OWASP NodeGoat (:4000)
- GoVWA (:8089)
- OWASP WebGoat (:8080/WebGoat)
"""

import sys
import os
import asyncio
import json
import random
import uuid
import httpx

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ.setdefault("MAX_AUDIT_CANDIDATES", "15")

from core.logic_auditor.auditor import LogicAuditor


def register_and_login_crapi(base_url: str, label: str):
    email = f"nastra_{label}_{uuid.uuid4().hex[:6]}@example.com"
    phone = f"9{random.randint(100000000, 999999999)}"
    password = "Password123!"
    httpx.post(
        f"{base_url}/identity/api/auth/signup",
        json={"name": f"NAstra {label}", "email": email, "number": phone, "password": password},
        timeout=10,
    )
    r2 = httpx.post(
        f"{base_url}/identity/api/auth/login",
        json={"email": email, "password": password},
        timeout=10,
    )
    token = r2.json().get("token", "") if r2.status_code == 200 else ""
    return email, password, token


async def audit_target(
    name: str,
    url: str,
    credentials: str = "",
    auth_headers: dict = None,
    secondary_auth_headers: dict = None,
    max_steps: int = 10,
    timeout_s: int = 180,
):
    print(f"\n{'='*70}\n[FLEET SWEEP] Auditing {name} ({url})\n{'='*70}")
    auditor = LogicAuditor(
        target_url=url,
        credentials=credentials or None,
        auth_headers=auth_headers,
        secondary_auth_headers=secondary_auth_headers,
        headless=True,
        max_steps=max_steps,
        exploration_hard_limit=max_steps + 5,
        target_timeout=timeout_s,
    )
    blueprint = await auditor.run_audit()
    ui_routes = auditor.world_model.get_all_ui_routes()
    http_ops = auditor.world_model.get_http_operations()
    findings = blueprint.findings or []
    chains = getattr(blueprint, "attack_chains", []) or []

    print(f"[{name}] UI Routes={len(ui_routes)} | HTTP Ops={len(http_ops)} | Envelopes={len(blueprint.context_envelopes)} | Findings={len(findings)} | Chains={len(chains)}")
    for idx, f in enumerate(findings, 1):
        print(f"  {idx}. [{f.severity}] {f.title} | {f.endpoint} (param={f.parameter}, workflow={f.workflow_id})")

    return {
        "target": name,
        "url": url,
        "ui_routes": len(ui_routes),
        "http_ops": len(http_ops),
        "envelopes": len(blueprint.context_envelopes),
        "findings_count": len(findings),
        "attack_chains": len(chains),
        "findings": [
            {
                "title": f.title,
                "severity": f.severity,
                "endpoint": f.endpoint,
                "parameter": f.parameter,
                "workflow_id": f.workflow_id,
            }
            for f in findings
        ],
    }


async def main():
    results = []

    # 1. Juice Shop (:3000)
    results.append(await audit_target(
        "OWASP Juice Shop",
        "http://192.168.200.129:3000/",
        credentials="admin@juice-sh.op:admin123",
    ))

    # 2. crAPI (:8888) with dual-persona setup
    email_a, pass_a, tok_a = register_and_login_crapi("http://192.168.200.129:8888", "tenant_a")
    _eb, _pb, tok_b = register_and_login_crapi("http://192.168.200.129:8888", "tenant_b")
    results.append(await audit_target(
        "OWASP crAPI",
        "http://192.168.200.129:8888/",
        credentials=f"{email_a}:{pass_a}",
        auth_headers={"Authorization": f"Bearer {tok_a}"} if tok_a else None,
        secondary_auth_headers={"Authorization": f"Bearer {tok_b}"} if tok_b else None,
    ))

    # 3. DVWA (:8091)
    results.append(await audit_target(
        "DVWA",
        "http://192.168.200.129:8091/",
        credentials="admin:password",
    ))

    # 4. NodeGoat (:4000)
    results.append(await audit_target(
        "OWASP NodeGoat",
        "http://192.168.200.129:4000/",
        credentials="user1:User1_123",
    ))

    # 5. GoVWA (:8089)
    results.append(await audit_target(
        "GoVWA",
        "http://192.168.200.129:8089/",
    ))

    # 6. WebGoat (:8080)
    results.append(await audit_target(
        "OWASP WebGoat",
        "http://192.168.200.129:8080/WebGoat",
        credentials="admin:password",
    ))

    os.makedirs("output", exist_ok=True)
    with open("output/fleet_benchmark_sweep_summary.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print("\n[+] Fleet benchmark sweep saved to output/fleet_benchmark_sweep_summary.json")


if __name__ == "__main__":
    asyncio.run(main())
