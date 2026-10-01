import asyncio
import json
import logging
import time
import re
from pathlib import Path
from typing import Dict, List, Any, Optional
from config import config
from core.tool_runner import SingleToolRunner
from server.events import event_bus

logger = logging.getLogger("ai_asset_discovery.core.pipeline_engine")


class PipelineEngine:
    """
    Chained Tool Pipeline Execution Engine.
    Executes multi-step sequential workflows (e.g. Subfinder -> HTTPX -> Katana -> Nuclei),
    pipes output artifacts forward, records execution timeline, and emits live SSE events.
    """

    @staticmethod
    async def execute_pipeline(
        target: str,
        stages: List[str],
        custom_args: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        target_clean = target.strip()
        custom_args = custom_args or {}
        safe_target = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', target_clean)
        pipeline_id = f"pipe_{int(time.time())}_{safe_target}"
        start_time = time.time()

        stage_results: List[Dict[str, Any]] = []
        current_inputs = [target_clean]

        logger.info(f"Initiating Pipeline {pipeline_id} for target: {target_clean} with {len(stages)} stages: {stages}")
        event_bus.emit(
            "terminal_log",
            {"line": f"\x1b[36m[+] Starting Tool Pipeline for {target_clean} | Stages: {' -> '.join(stages)}\x1b[0m"},
            agent_name="PipelineEngine",
        )

        for idx, stage in enumerate(stages):
            stage_name = stage.lower().strip()
            stage_start = time.time()
            stage_args = custom_args.get(stage_name, "")

            event_bus.emit(
                "terminal_log",
                {"line": f"\x1b[33m[*] [Stage {idx+1}/{len(stages)}] Running {stage_name.upper()}...\x1b[0m"},
                agent_name="PipelineEngine",
            )

            # Determine target argument for this stage
            if stage_name in ("httpx", "nuclei") and len(current_inputs) > 1:
                # If we have multiple discovered hosts, use first few or target
                stage_target = current_inputs[0]
            else:
                stage_target = current_inputs[0] if current_inputs else target_clean

            # Execute Tool
            tool_res = await SingleToolRunner.run_tool(
                tool_name=stage_name,
                target=stage_target,
                custom_args=stage_args,
            )

            duration = round(time.time() - stage_start, 2)
            raw_out = tool_res.get("raw_output", "")

            # Parse outputs forward to next stage
            valid_extracted = []
            for line in raw_out.splitlines():
                line = line.strip()
                if not line or line.startswith("=") or line.startswith("[-]") or line.startswith("[!]") or "timed out" in line.lower() or "error" in line.lower():
                    continue
                token = line.split()[0] if line.split() else line
                if token.startswith("http://") or token.startswith("https://") or "." in token:
                    valid_extracted.append(token)

            if valid_extracted:
                current_inputs = valid_extracted[:20]

            stage_info = {
                "stage_index": idx + 1,
                "tool": stage_name,
                "target": stage_target,
                "duration": duration,
                "exit_code": tool_res.get("exit_code", 0),
                "output_preview": raw_out[:1000],
                "extracted_count": len(valid_extracted),
            }
            stage_results.append(stage_info)

            event_bus.emit(
                "terminal_log",
                {"line": f"\x1b[32m[+] [Stage {idx+1} Complete] {stage_name.upper()} finished in {duration}s ({len(valid_extracted)} items extracted).\x1b[0m"},
                agent_name="PipelineEngine",
            )

        total_duration = round(time.time() - start_time, 2)
        summary = {
            "pipeline_id": pipeline_id,
            "target": target_clean,
            "stages": stages,
            "total_duration": total_duration,
            "stage_results": stage_results,
            "status": "completed",
        }

        # Save pipeline execution artifact
        clean_target = target_clean.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0] or "general"
        pipeline_dir = config.output_dir / clean_target / "pipelines"
        pipeline_dir.mkdir(parents=True, exist_ok=True)
        with open(pipeline_dir / f"{pipeline_id}.json", "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

        event_bus.emit(
            "terminal_log",
            {"line": f"\x1b[32m[✅ PIPELINE COMPLETE] All {len(stages)} stages executed successfully in {total_duration}s.\x1b[0m"},
            agent_name="PipelineEngine",
        )

        return summary
