"""
Final Evidence Closure - Task 1: Juice Shop Controller-Managed Interaction Validation
Target: http://192.168.200.129:3000
Executes controller-managed UI actions and records full ActionResults,
WorldModel snapshots, network traffic, and intent verification evidence.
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
logger = logging.getLogger("final_closure_juice")

async def main():
    target_url = "http://192.168.200.129:3000"
    out_dir = Path("artifacts/phase2_2/final_closure/juice_shop")
    out_dir.mkdir(parents=True, exist_ok=True)

    log_file = out_dir / "exploration.log"
    file_handler = logging.FileHandler(str(log_file), mode="w", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logging.getLogger().addHandler(file_handler)

    logger.info("============================================================")
    logger.info("TASK 1: JUICE SHOP INTERACTION VALIDATION")
    logger.info(f"Target: {target_url}")
    logger.info("============================================================")

    wm = ApplicationWorldModel(target_url=target_url)
    ctrl = ExplorationController(world_model=wm)
    engine = BrowserEngine(
        headless=True,
        timeout_ms=10000,
        controller=ctrl,
    )

    t0 = time.time()
    try:
        # Execute controlled exploration: 5 actions ceiling, 45 seconds budget
        result = await engine.explore(
            target_url=target_url,
            max_actions=5,
            max_exploration_seconds=45,
        )
    except Exception as e:
        logger.error(f"Error during Juice Shop exploration: {e}", exc_info=True)
        result = None
    finally:
        await engine.close_runtime()
        logging.getLogger().removeHandler(file_handler)
        file_handler.close()

    elapsed = time.time() - t0

    action_records = []
    if result and result.world_model:
        for node_id, data in result.world_model.graph.nodes(data=True):
            if data.get("node_type") == "UIAction" and data.get("execution_history"):
                for entry in data.get("execution_history", []):
                    # Attach action metadata
                    record = {
                        "node_id": node_id,
                        "semantic_id": data.get("semantic_id"),
                        "label": data.get("label"),
                        "role": data.get("role"),
                        "action_type": data.get("action_type"),
                        "scoped_ref": data.get("latest_scoped_ref"),
                        "execution_details": entry,
                    }
                    action_records.append(record)

    # Save action results
    with open(out_dir / "action_results.json", "w", encoding="utf-8") as f:
        json.dump(action_records, f, indent=2)

    # Save world model snapshot
    wm_snapshot = result.world_model.export_snapshot() if (result and result.world_model) else {}
    with open(out_dir / "world_model.json", "w", encoding="utf-8") as f:
        json.dump(wm_snapshot, f, indent=2)

    # Save HAR file if present
    from urllib.parse import urlparse
    host_clean = urlparse(target_url).netloc.replace(":", "_")
    src_har = Path("output") / host_clean / "session_traffic.har"
    if src_har.exists():
        import shutil
        shutil.copyfile(src_har, out_dir / "session_traffic.har")

    logger.info(f"Juice Shop validation complete in {elapsed:.2f}s. Recorded {len(action_records)} actions.")

if __name__ == "__main__":
    asyncio.run(main())

