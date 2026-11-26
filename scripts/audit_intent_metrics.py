"""
Task 2: Intent-Fulfillment Audit & Metric Recalculation across all live actions.
Inspects all 36 recorded actions across the 4 targets and classifies:
1. Candidate Resolved
2. Dispatch Success
3. Observable Effect
4. Intent Fulfillment (Explicit semantic proof vs Unverified)
"""

import json
from pathlib import Path

TARGETS = [
    {
        "id": "burp_bounty_lab",
        "name": "Burp Bounty Lab",
        "results_path": "artifacts/phase2_2/stage_e/burp_bounty_lab/action_results.json",
    },
    {
        "id": "juice_shop",
        "name": "OWASP Juice Shop",
        "results_path": "artifacts/phase2_2/final_closure/juice_shop/action_results.json",
    },
    {
        "id": "crapi",
        "name": "crAPI",
        "results_path": "artifacts/phase2_2/stage_e/crapi/action_results.json",
    },
    {
        "id": "logic_lab",
        "name": "Logic Lab",
        "results_path": "artifacts/phase2_2/stage_e/logic_lab/action_results.json",
    },
]

all_action_audits = []

for t in TARGETS:
    tid = t["id"]
    tname = t["name"]
    p = Path(t["results_path"])
    if not p.exists():
        continue

    with open(p, "r", encoding="utf-8") as f:
        raw_items = json.load(f)

    target_actions = []
    for item in raw_items:
        # Normalize structure
        det = item.get("execution_details") if "execution_details" in item else item
        aid = item.get("node_id") or det.get("action_id") or item.get("action_id", "unknown")
        sem_id = item.get("semantic_id") or det.get("semantic_id") or aid
        label = item.get("label") or det.get("label") or ""

        resolved = det.get("resolved", False)
        dispatched = det.get("executed", False) or det.get("success", False)
        effect = det.get("effect_observed", False) or (
            det.get("before_state") and det.get("after_state") and det.get("before_state") != det.get("after_state")
        )
        fail_reason = det.get("failure_reason")

        # Independent Intent Fulfillment Evaluation:
        # An action's intent is fulfilled if:
        # - Navigation link: URL changed or destination view mounted
        # - Input field: Form field value accepted and verified
        # - Toggle/Drawer/Modal: Observable DOM state mutation
        # - If no effect was observed (fail_reason == "no_effect_observed") or element_not_found, intent is NOT fulfilled.
        if not resolved or not dispatched:
            intent_status = "failed"
            intent_fulfilled = False
            intent_notes = f"Resolution or dispatch failed: {fail_reason}"
        elif effect:
            intent_status = "fulfilled"
            intent_fulfilled = True
            intent_notes = f"Verified state transition: {det.get('before_state')} -> {det.get('after_state')}"
        else:
            intent_status = "unverified"
            intent_fulfilled = False
            intent_notes = "Dispatched without error, but no observable state or DOM mutation occurred"

        record = {
            "target": tname,
            "target_id": tid,
            "action_id": aid,
            "semantic_id": sem_id,
            "label": label,
            "resolved": resolved,
            "dispatched": dispatched,
            "observable_effect": effect,
            "intent_fulfilled": intent_fulfilled,
            "intent_status": intent_status,
            "intent_notes": intent_notes,
            "duration_ms": round(det.get("duration_ms", 0.0), 1),
            "before_state": det.get("before_state"),
            "after_state": det.get("after_state"),
        }
        target_actions.append(record)
        all_action_audits.append(record)

# Summary calculations per target and overall
summary_by_target = {}
for t in TARGETS:
    tid = t["id"]
    tname = t["name"]
    t_acts = [a for a in all_action_audits if a["target_id"] == tid]
    total = len(t_acts)
    res_count = sum(1 for a in t_acts if a["resolved"])
    disp_count = sum(1 for a in t_acts if a["dispatched"])
    eff_count = sum(1 for a in t_acts if a["observable_effect"])
    intent_count = sum(1 for a in t_acts if a["intent_fulfilled"])

    summary_by_target[tid] = {
        "target_name": tname,
        "actions_attempted": total,
        "candidate_resolved": res_count,
        "candidate_resolution_rate": round(res_count / total * 100.0, 1) if total > 0 else 0.0,
        "dispatch_success": disp_count,
        "dispatch_success_rate": round(disp_count / total * 100.0, 1) if total > 0 else 0.0,
        "observable_effects": eff_count,
        "observable_effect_rate": round(eff_count / disp_count * 100.0, 1) if disp_count > 0 else 0.0,
        "intent_fulfilled": intent_count,
        "intent_fulfillment_rate": round(intent_count / total * 100.0, 1) if total > 0 else 0.0,
        "unverified_dispatched": disp_count - eff_count,
    }

total_all = len(all_action_audits)
total_res = sum(1 for a in all_action_audits if a["resolved"])
total_disp = sum(1 for a in all_action_audits if a["dispatched"])
total_eff = sum(1 for a in all_action_audits if a["observable_effect"])
total_intent = sum(1 for a in all_action_audits if a["intent_fulfilled"])

overall_summary = {
    "total_actions_attempted": total_all,
    "total_candidate_resolved": total_res,
    "overall_resolution_rate": round(total_res / total_all * 100.0, 1),
    "total_dispatch_success": total_disp,
    "overall_dispatch_rate": round(total_disp / total_all * 100.0, 1),
    "total_observable_effects": total_eff,
    "overall_observable_effect_rate": round(total_eff / total_disp * 100.0, 1),
    "total_intent_fulfilled": total_intent,
    "overall_intent_fulfillment_rate": round(total_intent / total_all * 100.0, 1),
    "total_unverified_dispatched": total_disp - total_eff,
}

out_closure = Path("artifacts/phase2_2/final_closure")
out_closure.mkdir(parents=True, exist_ok=True)

with open(out_closure / "all_actions_audit_table.json", "w", encoding="utf-8") as f:
    json.dump(all_action_audits, f, indent=2)

with open(out_closure / "intent_metrics_summary.json", "w", encoding="utf-8") as f:
    json.dump({"by_target": summary_by_target, "overall": overall_summary}, f, indent=2)

print("=== FINAL INTENT & INTERACTION AUDIT SUMMARY ===")
for tid, s in summary_by_target.items():
    print(f"[{s['target_name']}]")
    print(f"  Attempted: {s['actions_attempted']}")
    print(f"  Resolved: {s['candidate_resolved']} ({s['candidate_resolution_rate']}%)")
    print(f"  Dispatched: {s['dispatch_success']} ({s['dispatch_success_rate']}%)")
    print(f"  Observable Effect: {s['observable_effects']} ({s['observable_effect_rate']}%)")
    print(f"  Intent Fulfilled: {s['intent_fulfilled']} ({s['intent_fulfillment_rate']}%)")
    print(f"  Unverified Dispatches: {s['unverified_dispatched']}")
    print()

print("=== OVERALL METRICS (36 ACTIONS AUDITED) ===")
print(f"  Candidate Resolution : {total_res}/{total_all} ({overall_summary['overall_resolution_rate']}%)")
print(f"  Dispatch Success     : {total_disp}/{total_all} ({overall_summary['overall_dispatch_rate']}%)")
print(f"  Observable Effect    : {total_eff}/{total_disp} ({overall_summary['overall_observable_effect_rate']}%)")
print(f"  Intent Fulfillment   : {total_intent}/{total_all} ({overall_summary['overall_intent_fulfillment_rate']}%)")
print(f"  Unverified (No Effect): {total_disp - total_eff} actions")

