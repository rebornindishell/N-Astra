"""
Full End-to-End Dual-Plane LogicAuditor Benchmark:
Runs LogicAuditor.run_audit() against OWASP Juice Shop (:3000) and OWASP crAPI (:8888)
using the newly integrated capabilities:
1. Structural & Semantic Frontier Prioritization
2. Autonomous Arazzo Stateful Workflow Synthesis & Execution
3. Hybrid DOM Verification (Playwright + HTTP)
4. RFC 7578 Multipart Serialization
"""

import sys
import os
import asyncio
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ.setdefault("MAX_AUDIT_CANDIDATES", "15")

from core.logic_auditor.auditor import LogicAuditor


async def benchmark_target(name: str, url: str, credentials: str = "", max_steps: int = 12, timeout_s: int = 180):
    print(f"\n{'='*70}\n[BENCHMARK] Starting {name} ({url})\n{'='*70}")
    auditor = LogicAuditor(
        target_url=url,
        credentials=credentials or None,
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

    print(f"[{name}] UI Routes Discovered: {len(ui_routes)}")
    print(f"[{name}] HTTP Operations Discovered: {len(http_ops)}")
    print(f"[{name}] Context Envelopes: {len(blueprint.context_envelopes)}")
    print(f"[{name}] Confirmed Findings: {len(findings)}")
    for idx, f in enumerate(findings, 1):
        print(f"  {idx}. [{f.severity}] {f.title} | {f.endpoint} (param={f.parameter}, workflow={f.workflow_id})")
    print(f"[{name}] Synthesized Attack Chains: {len(chains)}")
    return {
        "target": name,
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


async def main():
    results = []
    results.append(await benchmark_target(
        "OWASP Juice Shop",
        "http://192.168.200.129:3000/",
        credentials="admin@juice-sh.op:admin123",
        max_steps=12,
        timeout_s=180,
    ))
    results.append(await benchmark_target(
        "OWASP crAPI",
        "http://192.168.200.129:8888/",
        credentials="",
        max_steps=10,
        timeout_s=150,
    ))
    os.makedirs("output", exist_ok=True)
    with open("output/dual_plane_benchmark_summary.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print("\n[+] Benchmark summary saved to output/dual_plane_benchmark_summary.json")


if __name__ == "__main__":
    asyncio.run(main())
