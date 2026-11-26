"""
Stage E Live Validation Runner
Executes canonical closed-loop exploration across the 4 authorized lab targets:
1. Burp Bounty Lab: http://192.168.200.129:8088
2. OWASP Juice Shop: http://192.168.200.129:3000
3. crAPI: http://192.168.200.129:8888
4. Logic Lab: http://192.168.200.129:5016

Collects structured metrics and evidence into artifacts/phase2_2/stage_e/<target_folder>/
"""

import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Dict, Any, List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.browser.browser_engine import BrowserEngine
from core.logic_auditor.world_model import ApplicationWorldModel
from core.logic_auditor.exploration_controller import ExplorationController

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("validate_stage_e")

TARGETS = [
    {
        "id": "burp_bounty_lab",
        "name": "Burp Bounty Lab",
        "url": "http://192.168.200.129:8088",
        "max_actions": 12,
        "max_exploration_seconds": 60,
    },
    {
        "id": "juice_shop",
        "name": "OWASP Juice Shop",
        "url": "http://192.168.200.129:3000",
        "max_actions": 12,
        "max_exploration_seconds": 60,
    },
    {
        "id": "crapi",
        "name": "crAPI",
        "url": "http://192.168.200.129:8888",
        "max_actions": 12,
        "max_exploration_seconds": 60,
    },
    {
        "id": "logic_lab",
        "name": "Logic Lab",
        "url": "http://192.168.200.129:5016",
        "max_actions": 12,
        "max_exploration_seconds": 60,
    },
]


async def run_target_validation(target_info: Dict[str, Any]) -> Dict[str, Any]:
    tid = target_info["id"]
    tname = target_info["name"]
    turl = target_info["url"]
    max_act = target_info.get("max_actions", 12)
    max_sec = target_info.get("max_exploration_seconds", 60)

    out_dir = Path("artifacts/phase2_2/stage_e") / tid
    out_dir.mkdir(parents=True, exist_ok=True)

    log_file = out_dir / "exploration.log"
    file_handler = logging.FileHandler(str(log_file), mode="w", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logging.getLogger().addHandler(file_handler)

    logger.info(f"============================================================")
    logger.info(f"STARTING STAGE E VALIDATION: {tname} ({turl})")
    logger.info(f"============================================================")

    # Instantiate world model and controller
    wm = ApplicationWorldModel(target_url=turl)
    ctrl = ExplorationController(world_model=wm)
    engine = BrowserEngine(
        headless=True,
        timeout_ms=10000,
        controller=ctrl,
    )

    start_time = time.time()
    try:
        result = await engine.explore(
            target_url=turl,
            max_actions=max_act,
            max_exploration_seconds=max_sec,
        )
    except Exception as e:
        logger.error(f"Error exploring {tname}: {e}", exc_info=True)
        result = None
    finally:
        await engine.close_runtime()
        logging.getLogger().removeHandler(file_handler)
        file_handler.close()

    elapsed = time.time() - start_time

    # Inspect WorldModel graph to extract ActionResults, PageStates, Transitions, and UI Actions
    action_nodes = []
    page_states = []
    transitions = []
    routes = []
    observations = []

    total_candidate_observations = 0
    unique_action_nodes = 0

    if result and result.world_model:
        r_wm = result.world_model
        for node_id, data in r_wm.graph.nodes(data=True):
            ntype = data.get("node_type")
            if ntype == "UIAction":
                action_nodes.append((node_id, data))
                unique_action_nodes += 1
                total_candidate_observations += data.get("observation_count", 1)
            elif ntype == "PageState":
                page_states.append((node_id, data))
            elif ntype == "UIRoute":
                routes.append((node_id, data))
            elif ntype == "HTTPOperation":
                pass

        for u, v, k, data in r_wm.graph.edges(keys=True, data=True):
            if data.get("relationship") == "TRANSITIONS_TO":
                transitions.append((u, v, k, data))

    # Calculate metrics
    attempted_actions = 0
    resolved_elements = 0
    dispatched_actions = 0
    observable_effects = 0
    intent_fulfilled = 0
    action_results_records = []

    for node_id, data in action_nodes:
        hist = data.get("execution_history", [])
        if hist:
            for item in hist:
                attempted_actions += 1
                res = item.get("result", {})
                if res.get("attempted", False):
                    resolved_elements += 1
                if res.get("success", False):
                    dispatched_actions += 1
                if (
                    res.get("mutation_observed", False)
                    or res.get("url_changed", False)
                    or res.get("dialog_observed", False)
                ):
                    observable_effects += 1
                if res.get("intent_fulfilled", False) or res.get("verified", False):
                    intent_fulfilled += 1
                action_results_records.append(res)
        elif data.get("executed", False):
            attempted_actions += 1
            resolved_elements += 1
            dispatched_actions += 1
            if data.get("last_execution_verified", False):
                intent_fulfilled += 1

    # Triage candidates
    triage_candidates = []
    if result and result.world_model:
        triage_candidates = result.world_model.get_triage_candidates()

    # Deduplication rate
    merged_duplicates = max(0, total_candidate_observations - unique_action_nodes)
    dedup_rate = (
        (merged_duplicates / total_candidate_observations * 100.0)
        if total_candidate_observations > 0
        else 0.0
    )

    # Candidate resolution rate
    resolution_rate = (
        (resolved_elements / attempted_actions * 100.0)
        if attempted_actions > 0
        else (100.0 if attempted_actions == 0 and unique_action_nodes > 0 else 0.0)
    )

    # Dispatch success rate
    dispatch_rate = (
        (dispatched_actions / attempted_actions * 100.0)
        if attempted_actions > 0
        else 0.0
    )

    # Observable effect rate
    effect_rate = (
        (observable_effects / dispatched_actions * 100.0)
        if dispatched_actions > 0
        else 0.0
    )

    # Intent fulfillment rate
    intent_rate = (
        (intent_fulfilled / attempted_actions * 100.0)
        if attempted_actions > 0
        else 0.0
    )

    # Network attribution
    total_wire_obs = len(result.observations) if result else 0
    attributed_wire_obs = 0
    false_attributed_obs = 0
    if result:
        for obs in result.observations:
            ctx = getattr(obs, "action_context", None)
            if ctx:
                attributed_wire_obs += 1
                # Check if it was periodic background polling misattributed
                if getattr(obs, "is_background_poll", False):
                    false_attributed_obs += 1

    false_network_rate = (
        (false_attributed_obs / attributed_wire_obs * 100.0)
        if attributed_wire_obs > 0
        else 0.0
    )

    # Frontier utilization
    visited_r_count = len(result.visited_routes) if result else 0
    total_routes_count = len(routes)
    frontier_util = (
        (visited_r_count / total_routes_count * 100.0)
        if total_routes_count > 0
        else 100.0
    )

    # Triage promotion rate
    triage_promo_rate = (
        (len(triage_candidates) / max(1, len(routes) + len(result.discovered_operations if result else [])) * 100.0)
    )

    metrics = {
        "target_id": tid,
        "target_name": tname,
        "target_url": turl,
        "elapsed_seconds": round(elapsed, 2),
        "routes_discovered": len(routes),
        "routes_visited": visited_r_count,
        "page_states_discovered": len(page_states),
        "verified_state_transitions": len(transitions),
        "unique_ui_actions": unique_action_nodes,
        "total_action_observations": total_candidate_observations,
        "actions_attempted": attempted_actions,
        "elements_resolved": resolved_elements,
        "actions_dispatched": dispatched_actions,
        "observable_effects": observable_effects,
        "intent_fulfilled": intent_fulfilled,
        "wire_operations_discovered": len(result.discovered_operations) if result else 0,
        "wire_observations_captured": total_wire_obs,
        "wire_observations_attributed": attributed_wire_obs,
        "false_network_attributions": false_attributed_obs,
        "triage_candidates_promoted": len(triage_candidates),
        # Required percentages
        "candidate_resolution_rate": round(resolution_rate, 2),
        "dispatch_success_rate": round(dispatch_rate, 2),
        "observable_effect_rate": round(effect_rate, 2),
        "intent_fulfillment_rate": round(intent_rate, 2),
        "semantic_deduplication_rate": round(dedup_rate, 2),
        "false_network_attribution_rate": round(false_network_rate, 2),
        "frontier_utilization": round(frontier_util, 2),
        "triage_promotion_rate": round(triage_promo_rate, 2),
    }

    # Save evidence artifacts
    metrics_file = out_dir / "metrics.json"
    with open(metrics_file, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    action_results_file = out_dir / "action_results.json"
    with open(action_results_file, "w", encoding="utf-8") as f:
        json.dump(action_results_records, f, indent=2)

    wm_export = {}
    if result and result.world_model:
        wm_export = result.world_model.export_snapshot()
    world_model_file = out_dir / "world_model.json"
    with open(world_model_file, "w", encoding="utf-8") as f:
        json.dump(wm_export, f, indent=2)

    # Copy HAR file if generated
    from urllib.parse import urlparse
    host_clean = urlparse(turl).netloc.replace(":", "_")
    src_har = Path("output") / host_clean / "session_traffic.har"
    dst_har = out_dir / "session_traffic.har"
    if src_har.exists():
        import shutil
        shutil.copyfile(src_har, dst_har)

    logger.info(f"Target {tname} completed in {elapsed:.2f}s:")
    logger.info(f"  Actions Attempted: {attempted_actions}, Dispatched: {dispatched_actions}, Resolved: {resolved_elements}")
    logger.info(f"  Observable Effects: {observable_effects}, Intent Fulfilled: {intent_fulfilled}")
    logger.info(f"  State Transitions: {len(transitions)}, PageStates: {len(page_states)}")
    logger.info(f"  Routes Visited: {visited_r_count}/{len(routes)}, Triage Promoted: {len(triage_candidates)}")
    logger.info(f"  Resolution Rate: {resolution_rate:.1f}%, Dispatch Rate: {dispatch_rate:.1f}%")

    return metrics


async def main():
    all_metrics = []
    for t in TARGETS:
        m = await run_target_validation(t)
        all_metrics.append(m)

    summary_file = Path("artifacts/phase2_2/stage_e/summary_metrics.json")
    with open(summary_file, "w", encoding="utf-8") as f:
        json.dump(all_metrics, f, indent=2)
    logger.info(f"All 4 targets validated! Summary saved to {summary_file}")


if __name__ == "__main__":
    asyncio.run(main())
