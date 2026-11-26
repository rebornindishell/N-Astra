import asyncio
import json
import logging
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Dict, Any, Optional, List

from fastapi import FastAPI, BackgroundTasks, HTTPException, Query, Response, UploadFile, File, Form, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from config import config, verify_environment
from services.llm_factory import get_llm_client
from agents.orchestrator import AutonomousSecurityOrchestrator
from server.events import event_bus
from services.html_reporter import HTMLReporter
from services.tool_checker import get_all_tools_registry

# Core Managers & Engines
from core.targets_vault import targets_vault, TargetScopeItem
from core.playbooks import playbook_manager, PlaybookConfig
from core.copilot_engine import swarm_copilot, CopilotMessage
from core.tool_runner import SingleToolRunner
from core.pipeline_engine import PipelineEngine
from core.poc_verifier import AIPoCVerifier

# Integrated AI Engines
from core.brainstorm_fuzzer import BrainstormAIFuzzer
from core.hexstrike_decision_engine import HexStrikeDecisionEngine

# Integrations
from integrations.scanners.nessus_parser import NessusReportParser
from integrations.scanners.qualys_parser import QualysReportParser
from integrations.scanners.ai_validator import AIScannerValidator
from integrations.burp.burp_client import BurpSuiteClient
from integrations.burp.collaborator_client import OASTCollaboratorClient

# Next-Gen Architectural Pillars
from core.sarif_exporter import SARIFExporter
from core.chaining_engine import AttackPathChainingEngine
from core.waf_engine import WAFEngine
from core.bola_engine import DualRoleAuthEngine
from core.api_spec_ingestor import APISpecIngestor
from core.spa_crawler import SPACrawler
from core.oast_engine import OASTEngine
from core.llm_logger import llm_logger

logging.basicConfig(
    level=getattr(logging, config.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("n_astra.server.app")

app = FastAPI(
    title="N-Astra — Autonomous Offensive Security & CTEM Platform",
    description="N-Astra multi-agent security testing, DAST, and attack surface intelligence platform.",
    version="4.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Active missions tracker & clients
active_missions: Dict[str, Dict[str, Any]] = {}
burp_global_client = BurpSuiteClient()
oast_global_client = OASTCollaboratorClient()
global_oast_engine = OASTEngine()
global_waf_engine = WAFEngine()
global_spec_ingestor = APISpecIngestor()


class ChatRequest(BaseModel):
    message: str


class ApprovalDecisionRequest(BaseModel):
    approved: bool


class ToolRunRequest(BaseModel):
    tool: Optional[str] = None
    tool_name: Optional[str] = None
    target: Optional[str] = None
    target_url: Optional[str] = None
    custom_args: Optional[str] = None
    timeout: int = 180


class BurpTestRequest(BaseModel):
    base_url: str = "http://127.0.0.1:1337"
    api_key: Optional[str] = None


class SettingsUpdateRequest(BaseModel):
    llm_provider: Optional[str] = None
    ollama_host: Optional[str] = None
    ollama_model: Optional[str] = None
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    gemini_api_key: Optional[str] = None
    burp_base_url: Optional[str] = None
    burp_api_key: Optional[str] = None
    collaborator_server: Optional[str] = None


class MissionStartRequest(BaseModel):
    target_id: Optional[str] = None
    domain: Optional[str] = None
    target: Optional[str] = None
    seed_url: Optional[str] = None
    goal: Optional[str] = "Autonomous Pentest & Attack Surface Intelligence"
    playbook_id: Optional[str] = "full_web_api_pentest"
    playbook: Optional[str] = None
    enable_vuln_scan: bool = True
    enable_cve_scan: bool = True
    enable_dast: bool = True
    rate_limit: Optional[int] = None
    concurrency: Optional[int] = None
    enable_burp_dast: bool = False
    enable_burp_mcp: bool = False
    secondary_credentials: Optional[Dict[str, str]] = None
    enable_browser_spa: bool = True
    enable_brainstorm_fuzzing: bool = True
    enable_ai_nuclei_synthesis: bool = False
    proxy: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    enable_dast_server: bool = False
    credentials: Optional[Dict[str, str]] = None
    auth_headers: Optional[Dict[str, str]] = None


class TemplateGenerateRequest(BaseModel):
    prompt: str


class TemplateValidateRequest(BaseModel):
    yaml_content: str
    target_url: str


class TemplateScanRequest(BaseModel):
    yaml_content: str
    target_url: str


class BrainstormPredictRequest(BaseModel):
    target_url: str
    existing_paths: Optional[List[str]] = None
    tech_stack: Optional[List[str]] = None


class BrainstormProbeRequest(BaseModel):
    base_url: str
    candidate_paths: List[str]


class PipelineRunRequest(BaseModel):
    target: str
    stages: List[str]
    custom_args: Optional[Dict[str, str]] = None


class PoCGenerateRequest(BaseModel):
    finding_name: str
    target_url: str
    finding_details: Optional[Dict[str, Any]] = None
    severity: str = "HIGH"


class PoCExecuteRequest(BaseModel):
    script_code: str
    timeout: int = 15


class AssetCreateRequest(BaseModel):
    target: str
    hostname: str
    status_code: Optional[int] = 200
    ips: Optional[List[str]] = None
    webserver: Optional[str] = None
    technologies: Optional[List[str]] = None
    title: Optional[str] = None


class FindingCreateRequest(BaseModel):
    target: str
    name: str
    severity: str = "HIGH"
    matched_at: Optional[str] = None
    template_id: Optional[str] = None
    description: Optional[str] = None
    remediation: Optional[str] = None


class TriageRequest(BaseModel):
    status: str  # "CONFIRMED", "FALSE_POSITIVE", "ACCEPTED_RISK", "NEW"
    reason: Optional[str] = "Human Analyst Triage"
    learn_rule: Optional[bool] = False
    scope: Optional[str] = "target"  # "target" or "global"
    length_tolerance: Optional[int] = 15


class CreateTriageRuleRequest(BaseModel):
    target_domain: Optional[str] = "*"
    path_pattern: Optional[str] = "*"
    status_code: Optional[int] = None
    content_length: Optional[int] = None
    length_tolerance: Optional[int] = 25
    reason: Optional[str] = "Manual suppression rule"
    template_id: Optional[str] = "*"


class TriageSuggestRequest(BaseModel):
    finding: Dict[str, Any]
    target: str


class StrategyOptimizeRequest(BaseModel):
    target: str
    detected_technologies: List[str]
    open_ports: Optional[List[int]] = None


class WAFAnalyzeRequest(BaseModel):
    target_url: str
    custom_payload: Optional[str] = "1' OR '1'='1"


class SpecIngestRequest(BaseModel):
    content: str
    spec_type: Optional[str] = "openapi"


class BOLAEvaluateRequest(BaseModel):
    base_url: str
    user1_token: Optional[str] = None
    user2_token: Optional[str] = None
    endpoints: Optional[List[str]] = None


class OASTPayloadRequest(BaseModel):
    vulnerability_type: Optional[str] = "ssrf"
    target_domain: Optional[str] = "target.local"


# ============================================================================
# HEALTH & EVENT STREAM ENDPOINTS
# ============================================================================

@app.get("/api/health")
async def health_check():
    env_results = verify_environment()
    connected, burp_msg = burp_global_client.test_connection()
    return {
        "status": "online",
        "llm_provider": config.llm_provider,
        "ollama_model": config.ollama_model,
        "ollama_host": config.ollama_host,
        "burp_connected": connected,
        "burp_message": burp_msg,
        "environment": env_results,
    }


@app.get("/api/events")
async def stream_events():
    """Server-Sent Events (SSE) stream for live agent thought chains and telemetry."""
    queue = event_bus.subscribe()

    async def event_generator():
        try:
            history = event_bus.get_history(limit=25)
            yield f"event: history\ndata: {json.dumps(history)}\n\n"

            while True:
                payload = await queue.get()
                yield f"event: message\ndata: {json.dumps(payload)}\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            event_bus.unsubscribe(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


# ============================================================================
# LLM CONVERSATION AUDIT & STREAMING ENDPOINTS
# ============================================================================

@app.get("/api/llm/conversations")
async def get_llm_conversations(
    limit: int = 100,
    caller: Optional[str] = None,
):
    """
    Returns recent full conversations between our platform and local/remote LLMs.
    Includes request prompts, model params, latency, and full LLM response completions.
    """
    history = llm_logger.get_recent_conversations(limit=limit, caller_filter=caller)
    log_file = config.output_dir / "llm_conversations.jsonl"
    return {
        "total": len(history),
        "conversations": history,
        "log_file": str(log_file),
        "file_size_bytes": log_file.stat().st_size if log_file.exists() else 0,
        "active_model": config.ollama_model,
        "active_host": config.ollama_host,
    }


@app.get("/api/llm/conversations/export")
async def export_llm_conversations():
    """Download the complete LLM conversation audit log as JSONL."""
    log_file = config.output_dir / "llm_conversations.jsonl"
    if not log_file.exists() or log_file.stat().st_size == 0:
        return Response(content="No LLM conversation logs recorded yet.\n", media_type="text/plain")
    return FileResponse(
        path=str(log_file),
        filename="llm_conversations.jsonl",
        media_type="application/x-ndjson",
    )


@app.delete("/api/llm/conversations")
async def clear_llm_conversations():
    """Clears the in-memory and on-disk LLM conversation history."""
    llm_logger.clear()
    return {"status": "cleared"}


# ============================================================================
# RAW DAST & DAST SERVER LOGS INVENTORY
# ============================================================================

@app.get("/api/dast/raw-logs")
async def get_dast_raw_logs(target: Optional[str] = None):
    """
    Returns verified inventory and status of raw logs from standalone DAST and DAST server daemon.
    """
    results = []

    # 1. Check DAST server daemon logs and report
    server_log = config.output_dir / "nuclei_dast_server.log"
    server_report = config.output_dir / "nuclei_dast_report.json"

    if server_log.exists():
        results.append({
            "category": "dast_server",
            "name": "nuclei_dast_server.log",
            "path": str(server_log),
            "size_bytes": server_log.stat().st_size,
            "description": "Raw daemon execution stdout/stderr from Nuclei DAST Server (-dts -dast)",
        })
    if server_report.exists():
        results.append({
            "category": "dast_server",
            "name": "nuclei_dast_report.json",
            "path": str(server_report),
            "size_bytes": server_report.stat().st_size,
            "description": "Aggregated vulnerability findings JSON report from Nuclei DAST Server (-dtr)",
        })

    # 2. Check target-specific raw scanner logs
    search_dirs = []
    if target:
        t_clean = target.replace("\\", "/").strip("/")
        p = config.output_dir / t_clean
        if p.is_dir():
            search_dirs.append(p)
    else:
        # Search all subdirectories
        for root, dirs, files in os.walk(config.output_dir):
            r_path = Path(root)
            if r_path.name == "raw":
                search_dirs.append(r_path.parent)

    seen = set()
    for sdir in search_dirs:
        if sdir in seen:
            continue
        seen.add(sdir)
        target_name = sdir.name

        raw_dir = sdir / "raw"
        if raw_dir.is_dir():
            for raw_file in raw_dir.glob("*.jsonl"):
                results.append({
                    "category": "standalone_dast_raw",
                    "target": target_name,
                    "name": raw_file.name,
                    "path": str(raw_file),
                    "size_bytes": raw_file.stat().st_size,
                    "description": f"Wire-level request/response JSONL stream ({raw_file.name})",
                })

        live_log = sdir / "live_scanners.log"
        if live_log.exists():
            results.append({
                "category": "live_scanners_log",
                "target": target_name,
                "name": "live_scanners.log",
                "path": str(live_log),
                "size_bytes": live_log.stat().st_size,
                "description": f"Live unbuffered scanner process output log for {target_name}",
            })

    return {"status": "ok", "total_logs": len(results), "raw_logs": results}


# ============================================================================
# TOOLS REGISTRY & SINGLE TOOL RUNNER ENDPOINTS
# ============================================================================

@app.get("/api/tools")
async def list_tools():
    """Returns all supported tools with installed/missing status and paths."""
    return {"tools": get_all_tools_registry()}


@app.post("/api/tools/run")
async def run_single_tool(req: ToolRunRequest):
    """Execute an individual security tool and return stdout/stderr."""
    tool_to_use = req.tool or req.tool_name or ""
    target_to_use = req.target or req.target_url or ""
    if not tool_to_use or not target_to_use:
        raise HTTPException(status_code=400, detail="Missing required 'tool' or 'target' parameter.")
    result = await SingleToolRunner.run_tool(
        tool_name=tool_to_use,
        target=target_to_use,
        custom_args=req.custom_args,
        timeout=req.timeout,
    )
    return result


@app.get("/api/tools/history")
async def list_tool_runs(target: Optional[str] = None):
    runs = SingleToolRunner.list_run_history(target)
    return {"count": len(runs), "runs": runs}


@app.get("/api/tools/history/{run_id}")
async def get_tool_run_details(run_id: str):
    details = SingleToolRunner.get_run_details(run_id)
    if not details:
        raise HTTPException(status_code=404, detail="Run log not found.")
    return details


@app.delete("/api/tools/history/{run_id}")
async def delete_tool_run(run_id: str):
    deleted = SingleToolRunner.delete_run(run_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Run log not found.")
    return {"status": "deleted", "run_id": run_id}


# ============================================================================
# 🔗 MULTI-TOOL PIPELINE RUNNER
# ============================================================================

@app.post("/api/pipeline/run")
async def run_pipeline(req: PipelineRunRequest):
    if not req.stages:
        raise HTTPException(status_code=400, detail="At least one stage tool is required.")
    summary = await PipelineEngine.execute_pipeline(
        target=req.target,
        stages=req.stages,
        custom_args=req.custom_args,
    )
    return summary


# ============================================================================
# 🧪 AI CUSTOM PYTHON POC GENERATOR & SANDBOX EXECUTOR
# ============================================================================

@app.post("/api/poc/generate")
async def generate_poc_script(req: PoCGenerateRequest):
    res = await AIPoCVerifier.generate_poc_script(
        finding_name=req.finding_name,
        target_url=req.target_url,
        finding_details=req.finding_details,
        severity=req.severity,
    )
    return res


@app.post("/api/poc/execute")
async def execute_poc_script(req: PoCExecuteRequest):
    res = await AIPoCVerifier.execute_poc_script(
        script_code=req.script_code,
        timeout=req.timeout,
    )
    return res


# ============================================================================
# ⚡ AI NUCLEI TEMPLATE SYNTHESIZER & VALIDATOR (Nuclei-API)
# ============================================================================

@app.post("/api/templates/generate")
async def generate_nuclei_template(req: TemplateGenerateRequest):
    res = await AINucleiTemplateEngine.generate_template(req.prompt)
    return res


@app.post("/api/templates/validate")
async def validate_nuclei_template(req: TemplateValidateRequest):
    res = await asyncio.to_thread(AINucleiTemplateEngine.validate_and_scan, req.yaml_content, req.target_url)
    return res


@app.post("/api/templates/scan")
async def scan_nuclei_template(req: TemplateScanRequest):
    res = await asyncio.to_thread(AINucleiTemplateEngine.validate_and_scan, req.yaml_content, req.target_url)
    return res


# ============================================================================
# 🤖 BRAINSTORM AI-GUIDED CONTEXT-AWARE FUZZER
# ============================================================================

@app.post("/api/brainstorm/predict")
async def brainstorm_predict(req: BrainstormPredictRequest):
    paths = await BrainstormAIFuzzer.predict_paths(
        target=req.target_url,
        existing_paths=req.existing_paths or [],
        tech_stack=req.tech_stack or ["General Web"]
    )
    return {"target": req.target_url, "predicted_paths": paths}


@app.post("/api/brainstorm/probe")
async def brainstorm_probe(req: BrainstormProbeRequest):
    results = await asyncio.to_thread(BrainstormAIFuzzer.probe_paths, req.base_url, req.candidate_paths)
    return {"base_url": req.base_url, "results": results}


# ============================================================================
# 🧠 HEXSTRIKE AI STRATEGY & PARAMETER OPTIMIZER
# ============================================================================

@app.post("/api/strategy/optimize")
async def optimize_strategy(req: StrategyOptimizeRequest):
    plan = HexStrikeDecisionEngine.optimize_scan_strategy(
        target=req.target,
        detected_techs=req.detected_technologies,
        open_ports=req.open_ports or [80, 443]
    )
    return {"plan": plan}


@app.post("/api/burp/test")
async def test_burp_connection(req: BurpTestRequest):
    client = BurpSuiteClient(base_url=req.base_url, api_key=req.api_key)
    connected, msg = client.test_connection()
    return {"connected": connected, "message": msg}


@app.get("/api/burp-mcp/status")
async def get_burp_mcp_status():
    from services.burp_mcp_client import burp_mcp_client
    is_up = burp_mcp_client.check_connection()
    if is_up:
        burp_mcp_client.initialize()
    return {
        "status": "connected" if is_up else "disconnected",
        "connected": is_up,
        "host": burp_mcp_client.host,
        "port": burp_mcp_client.port,
        "endpoint": f"http://{burp_mcp_client.host}:{burp_mcp_client.port}/sse",
        "tools": burp_mcp_client.discovered_tools,
    }


# ============================================================================
# TARGETS VAULT CRUD ENDPOINTS
# ============================================================================

@app.get("/api/targets")
async def list_targets():
    vault_targets = [t.model_dump() for t in targets_vault.list_targets()]
    known_domains = {t["domain"].lower().rstrip("/") for t in vault_targets}
    output_path = config.output_dir
    
    if output_path.is_dir():
        for p in output_path.glob("**/findings.json"):
            rel = str(p.parent.relative_to(output_path)).replace("\\", "/").rstrip("/")
            if rel and rel.lower() not in known_domains:
                f_count, a_count, c_count = 0, 0, 0
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        f_count = len(json.load(f))
                except Exception:
                    pass
                assets_p = p.parent / "assets.json"
                if assets_p.is_file():
                    try:
                        with open(assets_p, "r", encoding="utf-8") as f:
                            a_count = len(json.load(f))
                    except Exception:
                        pass
                chains_p = p.parent / "attack_chains.json"
                if chains_p.is_file():
                    try:
                        with open(chains_p, "r", encoding="utf-8") as f:
                            c_count = len(json.load(f))
                    except Exception:
                        pass
                
                br_score = 0
                br_p = p.parent / "blast_radius.json"
                if br_p.is_file():
                    try:
                        with open(br_p, "r", encoding="utf-8") as f:
                            br_score = json.load(f).get("blast_radius_score", 0)
                    except Exception:
                        pass

                vault_targets.append({
                    "id": f"disc_{rel.replace('/', '_')}",
                    "name": rel,
                    "domain": rel,
                    "scope_type": "domain",
                    "inclusion_rules": [rel],
                    "exclusion_rules": [],
                    "auth_vault": {},
                    "environment": "discovered",
                    "description": f"Target: {rel}",
                    "created_at": p.parent.stat().st_mtime,
                    "last_scanned": p.parent.stat().st_mtime,
                    "assets_count": a_count,
                    "findings_count": f_count,
                    "chains_count": c_count,
                    "blast_radius_score": br_score,
                    "status": "completed" if f_count > 0 else "idle"
                })
                known_domains.add(rel.lower())
    return {"targets": vault_targets}


@app.post("/api/targets")
async def create_target(target_data: Dict[str, Any]):
    domain = target_data.get("domain", "").strip()
    if not domain:
        raise HTTPException(status_code=400, detail="Domain is required.")
    if not target_data.get("name"):
        target_data["name"] = domain
    target = targets_vault.add_target(target_data)
    return {"status": "created", "target": target.model_dump()}


@app.get("/api/targets/{target_path:path}/blast-radius")
async def get_target_blast_radius(target_path: str):
    target_dir = config.output_dir / target_path.replace("\\", "/")
    blast_file = target_dir / "blast_radius.json"
    chains_file = target_dir / "attack_chains.json"
    
    blast_data = {}
    chains_data = []
    
    if blast_file.is_file():
        try:
            with open(blast_file, "r", encoding="utf-8") as f:
                blast_data = json.load(f)
        except Exception:
            pass
            
    if chains_file.is_file():
        try:
            with open(chains_file, "r", encoding="utf-8") as f:
                chains_data = json.load(f)
        except Exception:
            pass

    if not blast_data and (target_dir / "findings.json").is_file():
        # Dynamically compute blast radius if not yet saved
        try:
            findings_data = []
            assets_data = []
            with open(target_dir / "findings.json", "r", encoding="utf-8") as f:
                findings_data = json.load(f)
            if (target_dir / "assets.json").is_file():
                with open(target_dir / "assets.json", "r", encoding="utf-8") as f:
                    assets_data = json.load(f)
            chainer = AttackPathChainingEngine()
            chainer.build_graph(assets=assets_data, findings=findings_data)
            blast_data = chainer.calculate_blast_radius(target_dir / "blast_radius.json")
            chains_data = chainer.identify_attack_chains(target_dir / "attack_chains.json")
        except Exception as e:
            logger.warning(f"Failed dynamic blast radius computation for {target_path}: {e}")

    return {
        "target": target_path,
        "blast_radius": blast_data or {"blast_radius_score": 0, "risk_tier": "LOW", "classification": "LOW_EXPOSURE"},
        "attack_chains": chains_data,
        "total_chains": len(chains_data)
    }


@app.get("/api/targets/{target_path:path}/attack-graph")
async def get_target_attack_graph(target_path: str):
    target_dir = config.output_dir / target_path.replace("\\", "/")
    cyto_file = target_dir / "attack_graph_cytoscape.json"
    legacy_file = target_dir / "graph.json"
    
    if cyto_file.is_file():
        return FileResponse(cyto_file, media_type="application/json")
    if legacy_file.is_file():
        return FileResponse(legacy_file, media_type="application/json")
        
    # Generate on the fly if findings exist
    if (target_dir / "findings.json").is_file():
        try:
            findings_data, assets_data = [], []
            with open(target_dir / "findings.json", "r", encoding="utf-8") as f:
                findings_data = json.load(f)
            if (target_dir / "assets.json").is_file():
                with open(target_dir / "assets.json", "r", encoding="utf-8") as f:
                    assets_data = json.load(f)
            chainer = AttackPathChainingEngine()
            chainer.build_graph(assets=assets_data, findings=findings_data)
            chainer.identify_attack_chains()
            graph_obj = chainer.export_cytoscape(cyto_file)
            return JSONResponse(content=graph_obj)
        except Exception as e:
            logger.error(f"Error building on-the-fly attack graph for {target_path}: {e}")

    return {"elements": {"nodes": [], "edges": []}}


@app.get("/api/targets/{target_path:path}/sarif")
async def get_target_sarif(target_path: str):
    target_dir = config.output_dir / target_path.replace("\\", "/")
    sarif_file = target_dir / "findings.sarif"
    if sarif_file.is_file():
        return FileResponse(sarif_file, media_type="application/json", filename=f"{target_path.replace('/', '_')}_findings.sarif")
        
    findings_file = target_dir / "findings.json"
    if findings_file.is_file():
        try:
            with open(findings_file, "r", encoding="utf-8") as f:
                findings = json.load(f)
            exporter = SARIFExporter(platform_name="SEC-AGI Autonomous Security Swarm", platform_version="4.0.0")
            exporter.export_sarif(findings, target_name=target_path, output_path=sarif_file)
            if sarif_file.is_file():
                return FileResponse(sarif_file, media_type="application/json", filename=f"{target_path.replace('/', '_')}_findings.sarif")
        except Exception as e:
            logger.error(f"Error generating SARIF on the fly: {e}")
            raise HTTPException(status_code=500, detail=str(e))
    raise HTTPException(status_code=404, detail="SARIF report not found for this target.")


@app.get("/api/targets/{target_path:path}/jira")
async def get_target_jira_tickets(target_path: str):
    target_dir = config.output_dir / target_path.replace("\\", "/")
    jira_file = target_dir / "jira_tickets.json"
    if jira_file.is_file():
        return FileResponse(jira_file, media_type="application/json", filename=f"{target_path.replace('/', '_')}_jira_tickets.json")
        
    findings_file = target_dir / "findings.json"
    if findings_file.is_file():
        try:
            with open(findings_file, "r", encoding="utf-8") as f:
                findings = json.load(f)
            exporter = SARIFExporter()
            tickets = exporter.export_jira_tickets(findings, output_path=jira_file)
            return JSONResponse(content=tickets)
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    raise HTTPException(status_code=404, detail="Jira export not found.")


@app.get("/api/targets/{target_path:path}/servicenow")
async def get_target_servicenow_incidents(target_path: str):
    target_dir = config.output_dir / target_path.replace("\\", "/")
    snow_file = target_dir / "servicenow_incidents.json"
    if snow_file.is_file():
        return FileResponse(snow_file, media_type="application/json", filename=f"{target_path.replace('/', '_')}_servicenow.json")
        
    findings_file = target_dir / "findings.json"
    if findings_file.is_file():
        try:
            with open(findings_file, "r", encoding="utf-8") as f:
                findings = json.load(f)
            exporter = SARIFExporter()
            incidents = exporter.export_servicenow_incidents(findings, output_path=snow_file)
            return JSONResponse(content=incidents)
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    raise HTTPException(status_code=404, detail="ServiceNow export not found.")


@app.get("/api/targets/{target_path:path}/findings")
async def get_target_specific_findings(target_path: str):
    target_dir = config.output_dir / target_path.replace("\\", "/")
    findings_file = target_dir / "findings.json"
    if findings_file.is_file():
        try:
            with open(findings_file, "r", encoding="utf-8") as f:
                findings = json.load(f)
            return {"target": target_path, "count": len(findings), "findings": findings}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    return {"target": target_path, "count": 0, "findings": []}


@app.get("/api/targets/{target_path:path}/assets")
async def get_target_specific_assets(target_path: str):
    target_dir = config.output_dir / target_path.replace("\\", "/")
    assets_file = target_dir / "assets.json"
    if assets_file.is_file():
        try:
            with open(assets_file, "r", encoding="utf-8") as f:
                assets = json.load(f)
            return {"target": target_path, "count": len(assets), "assets": assets}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))
    return {"target": target_path, "count": 0, "assets": []}


@app.get("/api/targets/{target_path:path}/logs")
async def get_target_specific_logs(target_path: str):
    norm_path = target_path.replace("\\", "/").strip().replace("http://", "").replace("https://", "")
    target_dir = config.output_dir / norm_path
    
    candidates = [
        target_dir / "live_scanners.log",
        target_dir / "raw_tools_execution.log",
        config.output_dir / norm_path.split("/")[0] / "live_scanners.log",
        config.output_dir / "live_scanners.log",
        config.output_dir / "raw_tools_execution.log",
    ]
    for c in candidates:
        if c.is_file() and c.stat().st_size > 0:
            try:
                with open(c, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                    tail_lines = [l.rstrip("\r\n") for l in lines[-1000:]]
                    return {
                        "target": target_path,
                        "log_file": str(c.name),
                        "total_lines": len(lines),
                        "lines": tail_lines,
                    }
            except Exception as e:
                logger.warning(f"Failed to read logs at {c}: {e}")
    return {"target": target_path, "log_file": None, "total_lines": 0, "lines": []}



@app.get("/api/targets/{target_id_or_domain}")
async def get_target(target_id_or_domain: str):
    target = targets_vault.get_target(target_id_or_domain)
    domain_clean = target.domain if target else target_id_or_domain
    domain_dir = config.output_dir / domain_clean.replace("\\", "/")
    
    assets, findings, intel, chains = [], [], [], []

    for fname, var in [("assets.json", assets), ("findings.json", findings), ("research_intel.json", intel), ("attack_chains.json", chains)]:
        p = domain_dir / fname
        if p.is_file():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    var.extend(json.load(f))
            except Exception:
                pass

    target_dict = target.model_dump() if target else {
        "id": f"disc_{domain_clean.replace('/', '_')}",
        "name": domain_clean,
        "domain": domain_clean,
        "scope_type": "domain",
        "assets_count": len(assets),
        "findings_count": len(findings),
        "chains_count": len(chains),
        "status": "completed" if len(findings) > 0 else "idle"
    }

    return {
        "target": target_dict,
        "assets": assets,
        "findings": findings,
        "research_intel": intel,
        "attack_chains": chains,
    }


@app.put("/api/targets/{target_id}")
async def update_target(target_id: str, updates: Dict[str, Any]):
    target = targets_vault.update_target(target_id, updates)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    return {"status": "updated", "target": target.model_dump()}


@app.delete("/api/targets/{target_id}")
async def delete_target(target_id: str, purge_data: bool = Query(default=False)):
    success = targets_vault.delete_target(target_id, purge_data=purge_data)
    if not success:
        raise HTTPException(status_code=404, detail="Target not found.")
# ============================================================================
# SECURITY FINDINGS & EXECUTIVE REPORT ENDPOINTS
# ============================================================================

@app.get("/api/findings")
async def get_all_findings(target: Optional[str] = None):
    """Returns aggregated security findings across all targets or filtered by target domain."""
    all_findings = []
    output_path = config.output_dir
    
    if target:
        target_dirs = [output_path / target]
    else:
        target_dirs = [p for p in output_path.iterdir() if p.is_dir()] if output_path.exists() else []

    for tdir in target_dirs:
        findings_file = tdir / "findings.json"
        if findings_file.is_file():
            try:
                with open(findings_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data:
                        if "target_domain" not in item:
                            item["target_domain"] = tdir.name
                        all_findings.append(item)
            except Exception:
                pass

    return {"count": len(all_findings), "findings": all_findings}


@app.post("/api/findings")
async def create_finding(req: FindingCreateRequest):
    target_clean = req.target.strip().lower()
    target_dir = config.output_dir / target_clean
    target_dir.mkdir(parents=True, exist_ok=True)
    findings_file = target_dir / "findings.json"

    findings = []
    if findings_file.is_file():
        try:
            with open(findings_file, "r", encoding="utf-8") as f:
                findings = json.load(f)
        except Exception:
            findings = []

    new_finding = {
        "name": req.name,
        "severity": req.severity.upper(),
        "matched_at": req.matched_at or f"https://{target_clean}",
        "template_id": req.template_id or "manual-finding",
        "description": req.description or "Manually recorded vulnerability finding.",
        "remediation": req.remediation or "Apply vendor patch and review access controls.",
        "source_tool": "Manual / User",
        "target_domain": target_clean,
    }
    findings.append(new_finding)
    with open(findings_file, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

    return {"status": "created", "finding": new_finding}


@app.put("/api/findings/{target}/{finding_idx}")
async def update_finding(target: str, finding_idx: int, updates: Dict[str, Any]):
    target_clean = target.strip().lower()
    findings_file = config.output_dir / target_clean / "findings.json"
    if not findings_file.is_file():
        raise HTTPException(status_code=404, detail="Findings file not found.")

    with open(findings_file, "r", encoding="utf-8") as f:
        findings = json.load(f)

    if finding_idx < 0 or finding_idx >= len(findings):
        raise HTTPException(status_code=404, detail="Finding index out of range.")

    findings[finding_idx].update(updates)
    with open(findings_file, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

    return {"status": "updated", "finding": findings[finding_idx]}


@app.delete("/api/findings/{target}/{finding_idx}")
async def delete_finding(target: str, finding_idx: int):
    target_clean = target.strip().lower()
    findings_file = config.output_dir / target_clean / "findings.json"
    if not findings_file.is_file():
        raise HTTPException(status_code=404, detail="Findings file not found.")

    with open(findings_file, "r", encoding="utf-8") as f:
        findings = json.load(f)

    if finding_idx < 0 or finding_idx >= len(findings):
        raise HTTPException(status_code=404, detail="Finding index out of range.")

    deleted = findings.pop(finding_idx)
    with open(findings_file, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

    return {"status": "deleted", "finding": deleted}


@app.post("/api/findings/{target_path:path}/{finding_idx}/triage")
async def triage_finding(target_path: str, finding_idx: int, req: TriageRequest):
    target_clean = urllib.parse.unquote(target_path).strip().lower()
    target_dir = config.output_dir / target_clean
    findings_file = target_dir / "findings.json"
    if not findings_file.is_file():
        matches = list(config.output_dir.glob(f"**/{target_clean}/findings.json"))
        if matches:
            findings_file = matches[0]
        else:
            raise HTTPException(status_code=404, detail=f"Findings file for target '{target_path}' not found.")

    with open(findings_file, "r", encoding="utf-8") as f:
        findings = json.load(f)

    if finding_idx < 0 or finding_idx >= len(findings):
        raise HTTPException(status_code=404, detail="Finding index out of range.")

    target_f = findings[finding_idx]
    target_f["triage_status"] = req.status.upper()
    target_f["triage_reason"] = req.reason
    target_f["triaged_at"] = time.strftime("%Y-%m-%d %H:%M:%S")

    learned_rule = None
    if req.learn_rule and req.status.upper() == "FALSE_POSITIVE":
        from core.triage_store import triage_store
        learned_rule = triage_store.record_decision(
            target_domain=target_clean,
            finding=target_f,
            status="FALSE_POSITIVE",
            reason=req.reason or "Analyst marked as False Positive",
            scope=req.scope or "target",
            length_tolerance=req.length_tolerance or 15,
        )
        if learned_rule:
            target_f["suppressed_by_rule"] = learned_rule.get("id")

    with open(findings_file, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

    return {
        "status": "triaged",
        "finding": target_f,
        "learned_rule": learned_rule,
    }


@app.get("/api/triage/rules")
async def get_triage_rules():
    from core.triage_store import triage_store
    return {"rules": triage_store.list_rules()}


@app.post("/api/triage/rules")
async def create_triage_rule(req: CreateTriageRuleRequest):
    from core.triage_store import triage_store
    rule = triage_store.add_manual_rule(
        target_domain=req.target_domain or "*",
        path_pattern=req.path_pattern or "*",
        status_code=req.status_code,
        content_length=req.content_length,
        length_tolerance=req.length_tolerance or 25,
        reason=req.reason or "Manual suppression rule",
        template_id=req.template_id or "*",
    )
    return {"status": "created", "rule": rule}



@app.delete("/api/triage/rules/{rule_id}")
async def delete_triage_rule(rule_id: str):
    from core.triage_store import triage_store
    success = triage_store.delete_rule(rule_id)
    if not success:
        raise HTTPException(status_code=404, detail="Rule not found.")
    return {"status": "deleted", "rule_id": rule_id}


@app.post("/api/triage/suggest")
async def suggest_triage(req: TriageSuggestRequest):
    from core.triage_store import triage_store
    is_supp, match_rule = triage_store.is_suppressed(req.finding, req.target)
    if is_supp:
        return {
            "suggested_status": "FALSE_POSITIVE",
            "confidence": 0.98,
            "rationale": f"Matches learned active learning rule [{match_rule.get('id')}]: {match_rule.get('reason')}",
            "matched_rule": match_rule,
        }

    # Heuristic evaluation
    details = req.finding.get("details") or {}
    sc = details.get("status_code")
    cl = details.get("content_length", 0)
    tpl = req.finding.get("template_id", "")

    if tpl == "brainstorm-path-discovery" and sc in (401, 403):
        return {
            "suggested_status": "FALSE_POSITIVE",
            "confidence": 0.95,
            "rationale": f"Endpoint returned HTTP {sc} ({cl} bytes). Standard perimeter access denial, not confirmed data disclosure.",
            "matched_rule": None,
        }

    return {
        "suggested_status": "CONFIRMED",
        "confidence": 0.85,
        "rationale": "Finding displays verified vulnerability or verified active exposure proof.",
        "matched_rule": None,
    }


# =========================================================================
# NUCLEI DAST SERVER DAEMON CONTROLLER
# =========================================================================
@app.get("/api/dast-server/status")
async def get_dast_server_status():
    from core.nuclei_dast_server import nuclei_dast_server
    return {
        "running": nuclei_dast_server.is_running(),
        "host": nuclei_dast_server.host,
        "port": nuclei_dast_server.port,
        "report_file": str(nuclei_dast_server.report_path),
    }


@app.post("/api/dast-server/start")
async def start_dast_server():
    from core.nuclei_dast_server import nuclei_dast_server
    success = nuclei_dast_server.start()
    return {
        "status": "started" if success else "failed",
        "running": nuclei_dast_server.is_running(),
        "host": nuclei_dast_server.host,
        "port": nuclei_dast_server.port,
    }


@app.post("/api/dast-server/stop")
async def stop_dast_server():
    from core.nuclei_dast_server import nuclei_dast_server
    nuclei_dast_server.stop()
    return {"status": "stopped", "running": False}



@app.get("/api/assets")
async def get_all_assets(target: Optional[str] = None):
    all_assets = []
    output_path = config.output_dir
    if target:
        target_dirs = [output_path / target]
    else:
        target_dirs = [p for p in output_path.iterdir() if p.is_dir()] if output_path.exists() else []

    for d in target_dirs:
        assets_file = d / "assets.json"
        if assets_file.is_file():
            try:
                with open(assets_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data:
                        if isinstance(item, dict):
                            if "target" not in item:
                                item["target"] = d.name
                            all_assets.append(item)
            except Exception:
                pass
    return {"count": len(all_assets), "assets": all_assets}


@app.post("/api/assets")
async def create_asset(req: AssetCreateRequest):
    target_clean = req.target.strip().lower()
    target_dir = config.output_dir / target_clean
    target_dir.mkdir(parents=True, exist_ok=True)
    assets_file = target_dir / "assets.json"

    assets = []
    if assets_file.is_file():
        try:
            with open(assets_file, "r", encoding="utf-8") as f:
                assets = json.load(f)
        except Exception:
            assets = []

    new_asset = {
        "hostname": req.hostname,
        "url": f"https://{req.hostname}" if not req.hostname.startswith("http") else req.hostname,
        "status_code": req.status_code or 200,
        "ips": req.ips or [],
        "webserver": req.webserver or "Unknown",
        "technologies": req.technologies or [],
        "title": req.title or "",
        "source_tool": "Manual / Vault",
        "target": target_clean,
    }
    assets.append(new_asset)
    with open(assets_file, "w", encoding="utf-8") as f:
        json.dump(assets, f, indent=2)

    return {"status": "created", "asset": new_asset}


@app.delete("/api/assets/{target}/{asset_host}")
async def delete_asset(target: str, asset_host: str):
    target_clean = target.strip().lower()
    assets_file = config.output_dir / target_clean / "assets.json"
    if not assets_file.is_file():
        raise HTTPException(status_code=404, detail="Assets file not found.")

    with open(assets_file, "r", encoding="utf-8") as f:
        assets = json.load(f)

    filtered = [a for a in assets if (a.get("hostname") or a.get("host") or a.get("url")) != asset_host]
    with open(assets_file, "w", encoding="utf-8") as f:
        json.dump(filtered, f, indent=2)

    return {"status": "deleted", "remaining": len(filtered)}


@app.get("/api/reports")
async def list_all_reports():
    reports = []
    base_dir = config.output_dir
    if base_dir.exists():
        for d in base_dir.iterdir():
            if d.is_dir():
                rep = d / "report.html"
                if rep.is_file():
                    reports.append({
                        "target": d.name,
                        "report_url": f"/api/report/{d.name}",
                        "file_size": rep.stat().st_size,
                        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rep.stat().st_mtime)),
                    })
    return {"count": len(reports), "reports": reports}


@app.delete("/api/reports/{target_domain}")
async def delete_report(target_domain: str):
    target_clean = target_domain.strip().lower()
    report_file = config.output_dir / target_clean / "report.html"
    if report_file.is_file():
        report_file.unlink(missing_ok=True)
        return {"status": "deleted", "target": target_clean}
    raise HTTPException(status_code=404, detail="Report not found.")


@app.get("/api/reports/{target_domain}")
async def get_report_html(target_domain: str):
    report_file = config.output_dir / target_domain / "report.html"
    if not report_file.is_file():
        raise HTTPException(status_code=404, detail=f"Report not generated yet for {target_domain}.")
    return FileResponse(report_file, media_type="text/html")


# ============================================================================
# PLAYBOOKS ENDPOINTS
# ============================================================================

@app.get("/api/playbooks")
async def list_playbooks():
    return {"playbooks": [p.model_dump() for p in playbook_manager.list_playbooks()]}


@app.put("/api/playbooks/{playbook_id}")
async def update_playbook(playbook_id: str, updates: Dict[str, Any]):
    pb = playbook_manager.update_playbook(playbook_id, updates)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found.")
    return {"status": "updated", "playbook": pb.model_dump()}


# ============================================================================
# CONVERSATIONAL COPILOT & HUMAN-IN-THE-LOOP (HITL) ENDPOINTS
# ============================================================================

@app.get("/api/copilot/messages")
async def get_copilot_messages():
    return {"messages": [m.model_dump() for m in swarm_copilot.get_messages()]}


@app.post("/api/copilot/chat")
async def send_copilot_message(req: ChatRequest):
    agent_msg = await swarm_copilot.handle_user_message(req.message)
    return {"response": agent_msg.model_dump()}


@app.post("/api/copilot/stream")
async def stream_copilot_tokens(req: ChatRequest):
    async def token_generator():
        async for chunk in swarm_copilot.stream_copilot_response(req.message):
            yield f"data: {json.dumps(chunk)}\n\n"
    return StreamingResponse(token_generator(), media_type="text/event-stream")


@app.get("/api/copilot/approvals")
async def get_pending_approvals():
    return {"approvals": [a.model_dump() for a in swarm_copilot.get_pending_approvals()]}


@app.post("/api/copilot/approvals/{request_id}")
async def submit_approval_decision(request_id: str, req: ApprovalDecisionRequest):
    swarm_copilot.submit_approval_decision(request_id, req.approved)
    return {"status": "decision_recorded", "request_id": request_id, "approved": req.approved}


# ============================================================================
# SCANNER REPORT INGESTION ENDPOINT
# ============================================================================

@app.post("/api/upload-report")
async def upload_scanner_report(
    domain: str = Form(...),
    file: UploadFile = File(...),
):
    clean_domain = domain.strip().lower()
    target_dir = config.output_dir / clean_domain
    target_dir.mkdir(parents=True, exist_ok=True)

    temp_suffix = Path(file.filename or "report.xml").suffix
    with tempfile.NamedTemporaryFile(delete=False, suffix=temp_suffix) as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp_path = Path(tmp.name)

    try:
        parsed_data = {}
        if temp_suffix.lower() == ".nessus" or "nessus" in file.filename.lower():
            parsed_data = NessusReportParser.parse_file(tmp_path)
        else:
            parsed_data = QualysReportParser.parse_file(tmp_path)

        findings_file = target_dir / "findings.json"
        existing_findings = []
        if findings_file.is_file():
            try:
                with open(findings_file, "r", encoding="utf-8") as f:
                    existing_findings = json.load(f)
            except Exception:
                pass

        assets_file = target_dir / "assets.json"
        live_hosts = [clean_domain]
        if assets_file.is_file():
            try:
                with open(assets_file, "r", encoding="utf-8") as f:
                    assets_data = json.load(f)
                    live_hosts.extend([a.get("hostname") for a in assets_data if a.get("hostname")])
            except Exception:
                pass

        validated = AIScannerValidator.validate_findings_against_perimeter(
            scanner_findings=parsed_data.get("findings", []),
            live_hosts=list(set(live_hosts)),
        )

        all_findings = existing_findings + validated
        with open(findings_file, "w", encoding="utf-8") as f:
            json.dump(all_findings, f, indent=2)

        HTMLReporter.generate_report(target_dir, clean_domain)

        tgt = targets_vault.get_target(clean_domain)
        if not tgt:
            targets_vault.add_target({"domain": clean_domain, "name": clean_domain})

        event_bus.emit(
            "report_ingested",
            {
                "target": clean_domain,
                "filename": file.filename,
                "source": parsed_data.get("source_type"),
                "total_imported": len(validated),
                "verified_live": len([v for v in validated if v.get("ai_validation_status") == "VERIFIED_EXPOSED"]),
            },
            agent_name="ScannerIngestorSwarm",
        )

        return {
            "status": "success",
            "target": clean_domain,
            "filename": file.filename,
            "total_imported": len(validated),
            "findings": validated[:15],
        }
    finally:
        tmp_path.unlink(missing_ok=True)


# ============================================================================
# MISSION LAUNCH & CONTROL
# ============================================================================

async def run_mission_task(req: MissionStartRequest):
    raw_target = (req.domain or req.target or "").strip()
    seed_url = req.seed_url
    if not seed_url and ("://" in raw_target or "/" in raw_target):
        seed_url = raw_target if raw_target.startswith("http") else f"http://{raw_target}"

    from models.domain import validate_domain
    try:
        clean_domain = validate_domain(raw_target)
    except Exception:
        clean_domain = raw_target

    profile = req.playbook_id or req.playbook or "full_web_api_pentest"

    try:
        client = get_llm_client(provider=req.provider, model=req.model)
        orchestrator = AutonomousSecurityOrchestrator(llm_client=client)
        active_missions[clean_domain] = {"status": "running", "target": clean_domain, "seed_url": seed_url}
        if raw_target != clean_domain:
            active_missions[raw_target] = {"status": "running", "target": clean_domain, "seed_url": seed_url}

        result = await orchestrator.execute_mission(
            target_domain=clean_domain,
            profile=profile,
            proxy=req.proxy,
            enable_vuln_scan=req.enable_vuln_scan,
            enable_cve_scan=req.enable_cve_scan,
            enable_dast=req.enable_dast,
            enable_api=getattr(req, "enable_api", None),
            rate_limit=req.rate_limit,
            concurrency=req.concurrency,
            enable_burp_dast=req.enable_burp_dast,
            enable_burp_mcp=req.enable_burp_mcp,
            secondary_credentials=req.secondary_credentials,
            enable_browser_spa=req.enable_browser_spa,
            enable_dast_server=req.enable_dast_server,
            seed_url=seed_url,
            credentials=req.credentials,
            auth_headers=req.auth_headers,
        )
        active_missions[clean_domain] = {"status": "completed", "result": result}
        active_missions[raw_target] = {"status": "completed", "result": result}
    except Exception as exc:
        logger.error(f"Mission failed for {raw_target}: {exc}", exc_info=True)
        active_missions[clean_domain] = {"status": "failed", "error": str(exc)}
        active_missions[raw_target] = {"status": "failed", "error": str(exc)}
        event_bus.emit("mission_failed", {"target": clean_domain, "error": str(exc)}, agent_name="MasterOrchestrator")


@app.post("/api/scan")
async def start_scan(req: MissionStartRequest, background_tasks: BackgroundTasks):
    raw_domain = (req.domain or req.target or "").strip()
    if not raw_domain:
        raise HTTPException(status_code=400, detail="Domain or URL is required.")

    from models.domain import validate_domain
    try:
        clean_domain = validate_domain(raw_domain)
    except Exception:
        clean_domain = raw_domain.lower()

    if active_missions.get(clean_domain, {}).get("status") == "running" or active_missions.get(raw_domain, {}).get("status") == "running":
        return {"status": "already_running", "message": f"Mission for {clean_domain} is currently running."}

    seed_url = req.seed_url
    if not seed_url and ("://" in raw_domain or "/" in raw_domain):
        seed_url = raw_domain if raw_domain.startswith("http") else f"http://{raw_domain}"
    req.seed_url = seed_url

    tgt = targets_vault.get_target(clean_domain)
    if not tgt:
        targets_vault.add_target({"domain": clean_domain, "name": clean_domain, "seed_url": seed_url})

    profile = req.playbook_id or req.playbook or "full_web_api_pentest"
    background_tasks.add_task(run_mission_task, req)
    return {
        "status": "started",
        "target": clean_domain,
        "raw_target": raw_domain,
        "seed_url": seed_url,
        "playbook": profile,
        "message": f"Autonomous assessment mission initiated for {clean_domain}.",
    }



# ============================================================================
# SETTINGS & INTEGRATIONS ENDPOINTS
# ============================================================================

@app.get("/api/settings")
async def get_settings():
    return {
        "llm_provider": config.llm_provider,
        "ollama_host": config.ollama_host,
        "ollama_model": config.ollama_model,
        "burp_base_url": burp_global_client.base_url,
        "burp_connected": burp_global_client.is_connected(),
        "collaborator_server": oast_global_client.collaborator_server,
    }


@app.post("/api/settings")
async def update_settings(req: SettingsUpdateRequest):
    global burp_global_client, oast_global_client
    
    if req.llm_provider:
        config.llm_provider = req.llm_provider
    if req.ollama_host:
        config.ollama_host = req.ollama_host
    if req.ollama_model:
        config.ollama_model = req.ollama_model
    if req.burp_base_url:
        burp_global_client = BurpSuiteClient(base_url=req.burp_base_url, api_key=req.burp_api_key)
    if req.collaborator_server:
        oast_global_client = OASTCollaboratorClient(collaborator_server=req.collaborator_server)

    return {
        "status": "updated",
        "llm_provider": config.llm_provider,
        "ollama_model": config.ollama_model,
        "burp_connected": burp_global_client.is_connected(),
    }


@app.post("/api/burp/test")
async def test_burp_connection(req: BurpTestRequest):
    client = BurpSuiteClient(base_url=req.base_url, api_key=req.api_key)
    connected, msg = await asyncio.to_thread(client.test_connection)
    return {"connected": connected, "message": msg}


@app.get("/api/targets/{domain}/graph")
async def get_target_graph(domain: str):
    domain_dir = config.output_dir / domain
    graph_file = domain_dir / "graph.json"
    if graph_file.is_file():
        return FileResponse(graph_file, media_type="application/json")
    return {"elements": [], "total_nodes": 0, "total_edges": 0}


@app.get("/api/report/{domain}")
async def get_target_report(domain: str):
    domain_dir = config.output_dir / domain
    report_file = domain_dir / "report.html"
    if not report_file.is_file():
        if domain_dir.is_dir():
            report_path = HTMLReporter.generate_report(domain_dir, domain)
            return FileResponse(report_path, media_type="text/html")
        raise HTTPException(status_code=404, detail="Report not found.")
    return FileResponse(report_file, media_type="text/html")


# ============================================================================
# COTS PILLAR ACTION ENDPOINTS (WAF, SPEC, BOLA, OAST)
# ============================================================================

@app.post("/api/waf/analyze")
async def analyze_waf(req: WAFAnalyzeRequest):
    """Detects perimeter WAF and generates contextual evasion mutations."""
    url = req.target_url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url
    
    headers = {}
    body = ""
    status_code = 200
    try:
        import urllib.request
        import urllib.error
        req_obj = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        with urllib.request.urlopen(req_obj, timeout=5) as resp:
            headers = dict(resp.headers)
            body = resp.read(2048).decode("utf-8", errors="ignore")
            status_code = resp.status
    except urllib.error.HTTPError as e:
        headers = dict(e.headers)
        body = e.read(2048).decode("utf-8", errors="ignore")
        status_code = e.code
    except Exception as e:
        logger.warning(f"Failed to fetch {url} for WAF analysis: {e}")

    detection = global_waf_engine.fingerprint_waf(target_url=url)
    
    payload = req.custom_payload or "1' OR '1'='1"
    mutations = {
        "SQL Comment Interleaving": global_waf_engine.apply_evasion(payload, "comment_interleave"),
        "Space to Comment": global_waf_engine.apply_evasion(payload, "space_to_comment"),
        "Case Variation": global_waf_engine.apply_evasion(payload, "case_vary"),
        "Double URL Encoding": global_waf_engine.apply_evasion(payload, "double_urlencode"),
        "Unicode Normalization": global_waf_engine.apply_evasion(payload, "unicode_normalize"),
    }

    return {
        "target_url": url,
        "status_code": detection.get("status_code", 200),
        "waf_detected": detection.get("waf_name", "None"),
        "confidence": detection.get("confidence", 0.0),
        "matched_indicators": detection.get("matched_indicators", []),
        "evasion_profile": detection.get("evasion_profile", []),
        "original_payload": payload,
        "mutated_payloads": mutations,
    }


@app.post("/api/spec/ingest")
async def ingest_api_spec(req: SpecIngestRequest):
    """Parses OpenAPI or Postman JSON/YAML and returns structured endpoints."""
    try:
        endpoints = global_spec_ingestor.ingest_raw(req.content, format_type=req.spec_type or "auto")
        return {
            "status": "success",
            "total_endpoints": len(endpoints),
            "endpoints": [ep.model_dump() if hasattr(ep, "model_dump") else ep for ep in endpoints]
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to ingest API specification: {e}")


@app.post("/api/bola/evaluate")
async def evaluate_bola(req: BOLAEvaluateRequest):
    """Executes dual-role authorization diffing against target endpoints."""
    base_url = req.base_url.strip()
    user1_auth = {"Authorization": f"Bearer {req.user1_token}"} if req.user1_token else {}
    user2_auth = {"Authorization": f"Bearer {req.user2_token}"} if req.user2_token else {}
    
    engine = DualRoleAuthEngine(base_url=base_url, user1_auth=user1_auth, user2_auth=user2_auth)
    test_paths = req.endpoints or ["/users/v1/_debug", "/api/v1/user/1", "/rest/basket/1", "/api/admin/metrics"]
    
    results = []
    for path in test_paths:
        res = engine.test_endpoint(path, method="GET")
        if res:
            results.append(res)
            
    return {
        "base_url": base_url,
        "tested_count": len(test_paths),
        "bola_vulnerabilities": results,
    }


@app.get("/api/oast/telemetry")
async def get_oast_telemetry():
    """Returns OAST engine status and recent callback events."""
    lan_ip = global_oast_engine.advertised_host
    return {
        "status": "active" if global_oast_engine.is_running else "ready",
        "advertised_host": lan_ip,
        "port": global_oast_engine.local_port,
        "callback_url": f"http://{lan_ip}:{global_oast_engine.local_port}/",
        "total_events": len(global_oast_engine.callback_log),
        "recent_callbacks": global_oast_engine.callback_log[-25:],
    }


@app.post("/api/oast/payload")
async def generate_oast_payload(req: OASTPayloadRequest):
    """Generates unique trackable OAST payload token."""
    token, url = global_oast_engine.generate_payload(
        vulnerability_type=req.vulnerability_type or "ssrf",
        target_domain=req.target_domain or "target.local"
    )
    return {
        "nonce": token,
        "callback_url": url,
        "reproduction_curl": f"curl -i '{url}'",
        "dns_probe": f"{token}.{global_oast_engine.advertised_host}"
    }



# ============================================================================
# Next-Gen Multi-Domain & AI Security Endpoints (Cairn & ARTEX Architecture)
# ============================================================================

from core.blackboard import global_blackboard
from core.ai_security.prompt_injector import PromptInjectionProber
from core.ai_security.tool_poisoner import AgentToolPoisoningAuditor
from core.unified_knowledge_rag import unified_knowledge_rag

class BlackboardHintRequest(BaseModel):
    directive: str
    target_url: Optional[str] = None
    priority: float = 5.0

class AIPromptAuditRequest(BaseModel):
    endpoint_url: str
    baseline_response: str
    probe_response: str
    canary_token: Optional[str] = None

class AIToolAuditRequest(BaseModel):
    agent_endpoint: str
    tool_schemas: List[Dict[str, Any]]
    ingests_untrusted_input: bool = True

class RAGQueryRequest(BaseModel):
    query: str
    domain: Optional[str] = None
    top_k: int = 4


@app.get("/api/blackboard/graph")
async def get_blackboard_graph():
    """Returns dynamic Fact-Intent graph topology for live Cytoscape visualization."""
    return global_blackboard.get_graph_snapshot()


@app.get("/api/blackboard/facts")
async def get_blackboard_facts(domain: Optional[str] = None, target_url: Optional[str] = None):
    """Returns verified empirical facts from the stigmergic blackboard."""
    facts = global_blackboard.get_facts(domain=domain, target_url=target_url)
    return [f.model_dump() for f in facts]


@app.get("/api/blackboard/intents")
async def get_blackboard_intents(domain: Optional[str] = None, status: Optional[str] = None):
    """Returns actionable tasks and intent leases across the worker swarm."""
    intents = global_blackboard.get_intents(domain=domain, status=status)
    return [i.model_dump() for i in intents]


@app.post("/api/blackboard/hint")
async def post_operator_hint(req: BlackboardHintRequest):
    """Injects dynamic human-in-the-loop steering cues into the blackboard."""
    hint = global_blackboard.post_hint(
        directive=req.directive,
        target_url=req.target_url,
        priority=req.priority,
    )
    return {"status": "ok", "hint": hint.model_dump()}


@app.post("/api/ai-security/audit-prompt")
async def audit_ai_prompt(req: AIPromptAuditRequest):
    """Evaluates prompt divergence, system prompt leaks, and canary echo oracles."""
    prober = PromptInjectionProber(global_blackboard)
    canary = req.canary_token or prober.generate_canary()
    result = prober.evaluate_response(
        endpoint_url=req.endpoint_url,
        canary=canary,
        baseline_text=req.baseline_response,
        probe_response_text=req.probe_response,
    )
    return result.model_dump()


@app.post("/api/ai-security/audit-tool")
async def audit_ai_tools(req: AIToolAuditRequest):
    """Audits agent tool schemas for parameter injection into sinks and Lethal Trifecta."""
    auditor = AgentToolPoisoningAuditor()
    result = auditor.assess_lethal_trifecta(
        agent_endpoint=req.agent_endpoint,
        tool_schemas=req.tool_schemas,
        ingests_untrusted_input=req.ingests_untrusted_input,
    )
    return result.model_dump()


@app.post("/api/rag/query-tactics")
async def query_knowledge_tactics(req: RAGQueryRequest):
    """Sub-10ms semantic search over HackTricks and SecLists knowledge bases."""
    results = unified_knowledge_rag.query_tactics(
        query=req.query,
        domain=req.domain,
        top_k=req.top_k,
    )
    return {"query": req.query, "count": len(results), "results": results}


@app.websocket("/api/ws/copilot")
async def copilot_ws_endpoint(websocket: WebSocket):
    await websocket.accept()
    llm_client = get_llm_client()
    logger.info("[WS:COPILOT] Client connected to Main Agent Copilot")
    try:
        while True:
            data_raw = await websocket.receive_text()
            try:
                msg_obj = json.loads(data_raw)
                user_message = msg_obj.get("message", "").strip()
                target_scope = msg_obj.get("target", "General").strip()
            except Exception:
                user_message = data_raw.strip()
                target_scope = "General"

            if not user_message:
                continue

            # If user message is a steering directive, post as OperatorHint immediately
            if any(k in user_message.lower() for k in ("focus", "prioritize", "bypass", "skip", "pause", "stop", "steer", "test")):
                global_blackboard.post_hint(
                    directive=user_message,
                    target_url=target_scope if target_scope != "General" else None,
                    priority=8.0,
                )

            # Build contextual prompt with current blackboard snapshot
            snap = global_blackboard.get_graph_snapshot()
            stats = snap.get("statistics", {})
            recent_facts = global_blackboard.get_facts()[-5:]
            facts_summary = "\n".join(
                f"- [{f.domain}] {f.fact_type} on {f.target_url}: {list(f.data.keys())}"
                for f in recent_facts
            )

            system_context = f"""You are the N-Astra Autonomous Red Team Main Coordinator Agent (inspired by ARTEX & Cairn).
You lead autonomous worker swarms (Browser perception, API DAST, AI security, and Independent Verifier).
Current Target Scope: {target_scope}
Blackboard Stats: Facts: {stats.get('total_facts', 0)}, Pending Intents: {stats.get('pending_intents', 0)}, Completed: {stats.get('completed_intents', 0)}
Recent Facts:
{facts_summary or 'No facts registered yet.'}

Rules:
1. Always start your response with a <think> block explaining your strategic evaluation and next steps.
2. Provide concise, expert, actionable guidance to the operator.
3. If the operator gives a directive, acknowledge that you have updated the Blackboard Fact-Intent DAG and redirected worker task leases.
"""

            full_prompt = f"{system_context}\n\nOperator: {user_message}\n\nCoordinator Agent:"

            await websocket.send_json({"type": "start"})

            try:
                stream = llm_client.get_response(full_prompt, stream=True)
                async for chunk in stream:
                    token = getattr(chunk, "text", "") or ""
                    if token:
                        await websocket.send_json({"type": "token", "token": token})
            except Exception as err:
                logger.error(f"[WS:COPILOT] Streaming error: {err}")
                resp = await llm_client.get_response(full_prompt)
                await websocket.send_json({"type": "token", "token": str(resp)})

            await websocket.send_json({"type": "done"})

    except WebSocketDisconnect:
        logger.info("[WS:COPILOT] Client disconnected")
    except Exception as e:
        logger.error(f"[WS:COPILOT] Unexpected error: {e}", exc_info=True)


@app.websocket("/api/ws/telemetry")
async def telemetry_ws_endpoint(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            snap = global_blackboard.get_graph_snapshot()
            payload = {
                "type": "telemetry_update",
                "timestamp": time.time(),
                "stats": snap.get("statistics", {}),
                "recent_facts": [f.model_dump() for f in global_blackboard.get_facts()[-6:]],
                "pending_intents": [i.model_dump() for i in global_blackboard.get_intents(status="pending")[:4]],
            }
            await websocket.send_json(payload)
            await asyncio.sleep(1.0)
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"[WS:TELEMETRY] Connection closed: {e}")


# Mount Static Web UI
web_dir = Path(__file__).resolve().parent.parent / "web"
if web_dir.is_dir():
    app.mount("/", StaticFiles(directory=str(web_dir), html=True), name="web")
