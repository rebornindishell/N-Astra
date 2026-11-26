"""
Authenticated End-to-End Dual-Plane Audit on OWASP crAPI (:8888):
1. Registers two synthetic tenants (Tenant A and Tenant B) on crAPI.
2. Passes Tenant A credentials and Tenant B secondary auth headers into LogicAuditor.
3. Executes LogicAuditor.run_audit() with Structural Prioritization, Autonomous Arazzo
   Workflow Synthesis, and Hybrid DOM Verification enabled.
"""

import sys
import os
import asyncio
import json
import random
import uuid
import httpx

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ.setdefault("MAX_AUDIT_CANDIDATES", "20")

from core.logic_auditor.auditor import LogicAuditor


def register_and_login_crapi(base_url: str, label: str):
    email = f"nastra_{label}_{uuid.uuid4().hex[:6]}@example.com"
    phone = f"9{random.randint(100000000, 999999999)}"
    password = "Password123!"

    r1 = httpx.post(
        f"{base_url}/identity/api/auth/signup",
        json={"name": f"NAstra {label}", "email": email, "number": phone, "password": password},
        timeout=10,
    )
    r2 = httpx.post(
        f"{base_url}/identity/api/auth/login",
        json={"email": email, "password": password},
        timeout=10,
    )
    token = ""
    if r2.status_code == 200:
        token = r2.json().get("token", "")
    print(f"[crAPI Setup] {label}: email={email}, signup={r1.status_code}, login={r2.status_code}, has_token={bool(token)}")
    return email, password, token


async def main():
    base_url = "http://192.168.200.129:8888"
    email_a, pass_a, tok_a = register_and_login_crapi(base_url, "tenant_a")
    email_b, pass_b, tok_b = register_and_login_crapi(base_url, "tenant_b")

    auditor = LogicAuditor(
        target_url=f"{base_url}/",
        credentials=f"{email_a}:{pass_a}",
        auth_headers={"Authorization": f"Bearer {tok_a}"} if tok_a else None,
        secondary_auth_headers={"Authorization": f"Bearer {tok_b}"} if tok_b else None,
        headless=True,
        max_steps=15,
        exploration_hard_limit=20,
        target_timeout=240,
    )

    blueprint = await auditor.run_audit()
    ui_routes = auditor.world_model.get_all_ui_routes()
    http_ops = auditor.world_model.get_http_operations()
    findings = blueprint.findings or []
    chains = getattr(blueprint, "attack_chains", []) or []

    print(f"\n[OWASP crAPI Authenticated] UI Routes: {len(ui_routes)}, HTTP Ops: {len(http_ops)}, Envelopes: {len(blueprint.context_envelopes)}")
    print(f"[OWASP crAPI Authenticated] Confirmed Findings: {len(findings)}")
    for idx, f in enumerate(findings, 1):
        print(f"  {idx}. [{f.severity}] {f.title} | {f.endpoint} (param={f.parameter}, workflow={f.workflow_id})")
    print(f"[OWASP crAPI Authenticated] Synthesized Attack Chains: {len(chains)}")

    os.makedirs("output", exist_ok=True)
    summary = {
        "target": "OWASP crAPI (Authenticated)",
        "ui_routes": len(ui_routes),
        "http_ops": len(http_ops),
        "envelopes": len(blueprint.context_envelopes),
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
        "attack_chains": len(chains),
    }
    with open("output/crapi_authenticated_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


if __name__ == "__main__":
    asyncio.run(main())
