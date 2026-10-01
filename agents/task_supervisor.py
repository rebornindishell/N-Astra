"""
agents/task_supervisor.py

Autonomous Task Loop Supervisor (Investigator Loop).
Replaces static sequential pipelines with a dynamic priority-queued investigator loop:
1. Pops highest priority hypothesis from SQLite persistent state.
2. Acquires FastPool or SlowPool concurrency slot (zero head-of-line blocking).
3. Executes controlled test dispatch via Burp MCP or direct HTTP.
4. Analyzes diagnostic fingerprint for exploit confirmation or new behavioral leads.
5. If Confirmed: Records evidence, saves finding, and pre-populates Burp Repeater tab.
6. If New Behavior: Enqueues child escalation tasks into the hypothesis queue.
"""

import asyncio
import time
import logging
from typing import Any, Dict, List, Optional
from storage.repository import repo, PentestRepository
from core.concurrency_manager import concurrency_mgr
from core.fingerprinter import fingerprinter
from core.repeater_playbook import RepeaterPlaybookEngine
from core.graph_engine import AttackSurfaceKnowledgeGraph
from core.chaining_engine import AttackPathChainingEngine
from services.burp_mcp_client import burp_mcp_client
from server.events import event_bus

logger = logging.getLogger("ai_asset_discovery.agents.task_supervisor")


class AutonomousTaskSupervisor:
    """
    Continuous priority-queued supervisor running the investigator feedback loop.
    """

    def __init__(
        self,
        assessment_id: str,
        target_domain: str,
        max_requests: int = 150,
        circuit_breaker_error_limit: int = 5,
        repository: Optional[PentestRepository] = None,
    ):
        self.assessment_id = assessment_id
        self.target_domain = target_domain
        self.max_requests = max_requests
        self.error_limit = circuit_breaker_error_limit
        self.repo = repository or repo
        self.graph = AttackSurfaceKnowledgeGraph(root_target=target_domain, assessment_id=assessment_id)
        
        self.total_requests = 0
        self.consecutive_errors = 0
        self._is_stopped = False

    async def run_investigator_loop(self) -> Dict[str, Any]:
        """
        Executes the autonomous investigator loop until the queue is empty,
        budget is exhausted, or error circuit breaker trips.
        """
        event_bus.emit("terminal_log", {
            "line": f"\x1b[35m[*] [Task Supervisor] Starting autonomous investigator loop (Budget: {self.max_requests} requests)...\x1b[0m"
        })
        logger.info(f"[TaskSupervisor] Investigator loop started for assessment {self.assessment_id}")

        start_time = time.time()
        completed_tasks = 0

        while not self._is_stopped:
            # 1. Check budget limits
            if self.total_requests >= self.max_requests:
                event_bus.emit("terminal_log", {
                    "line": f"\x1b[33m[*] [Task Supervisor] Request budget limit ({self.max_requests}) reached. Halting loop.\x1b[0m"
                })
                break

            # 2. Check server health circuit breaker
            if self.consecutive_errors >= self.error_limit:
                event_bus.emit("terminal_log", {
                    "line": f"\x1b[31m[!] [Task Supervisor] Circuit breaker tripped: {self.consecutive_errors} consecutive server errors. Backing off.\x1b[0m"
                })
                break

            # 3. Pull highest-priority pending task from SQLite
            task = self.repo.pop_highest_priority_task(self.assessment_id)
            if not task:
                # No more pending tasks in queue
                event_bus.emit("terminal_log", {
                    "line": "\x1b[32m[+] [Task Supervisor] All hypotheses tested. Queue exhausted.\x1b[0m"
                })
                break

            # 4. Route task execution
            h_id = task["hypothesis_id"]
            endpoint = task["endpoint_url"]
            category = task["category"]
            is_time_based = "blind" in category.lower() or "delay" in category.lower()

            try:
                # Route through dual-pool concurrency manager (prevents head-of-line blocking)
                async with concurrency_mgr.auto_slot(is_time_based=is_time_based):
                    self.total_requests += 1
                    
                    # Execute via Burp MCP or fallback
                    resp = await asyncio.to_thread(
                        burp_mcp_client.send_http1_request,
                        method=task["details"].get("method", "GET"),
                        target_url=endpoint,
                        headers=task["details"].get("headers", {}),
                        body=task["details"].get("body"),
                        timeout=10,
                    )

                status_code = resp.get("status_code", 0)
                body = resp.get("body", "")
                headers = resp.get("headers", {})

                # Track consecutive 500 errors
                if status_code >= 500 or status_code == 0:
                    self.consecutive_errors += 1
                else:
                    self.consecutive_errors = 0

                # 5. Extract compact diagnostic fingerprint
                fp = fingerprinter.extract_fingerprint(
                    endpoint_url=endpoint,
                    method=task["details"].get("method", "GET"),
                    status_code=status_code,
                    headers=headers,
                    body=body,
                    params=task["details"].get("param_tested") and [task["details"]["param_tested"]],
                )

                # 6. Evaluate Result: Vulnerability Confirmation
                is_vuln = False
                vuln_proof = ""

                if fp["errors"]:
                    is_vuln = True
                    vuln_proof = f"Database error detected: {fp['errors'][0]}"
                elif "zero_negative" in task["details"].get("vector_type", "") and status_code == 200:
                    if "access_restricted" not in fp["auth_signals"] and len(body) > 100:
                        is_vuln = True
                        vuln_proof = f"Zero/negative boundary accepted with HTTP 200 ({len(body)} bytes)"

                if is_vuln:
                    event_bus.emit("terminal_log", {
                        "line": f"\x1b[31m[💥 VULNERABILITY CONFIRMED] {category.upper()} on {endpoint} | {vuln_proof}\x1b[0m"
                    })

                    # Record full evidence in SQLite
                    evidence_id = self.repo.record_evidence(
                        assessment_id=self.assessment_id,
                        task_id=h_id,
                        request_raw=f"{task['details'].get('method', 'GET')} {endpoint}",
                        response_raw=f"HTTP {status_code}\n\n{body[:500]}",
                        proof_snippet=vuln_proof,
                        status_code=status_code,
                    )

                    # Build finding dict
                    finding_item = {
                        "name": f"{category.upper()} Vulnerability",
                        "severity": "HIGH" if "sqli" in category else "MEDIUM",
                        "template_id": f"autonomous-{category}",
                        "matched_at": endpoint,
                        "type": category,
                        "proof": vuln_proof,
                        "details": fp,
                    }

                    # Seed Burp Suite Repeater Tab immediately
                    clean_path = endpoint.split("?")[0].rstrip("/").split("/")[-1] or "vuln"
                    tab_name = f"[AUTO] {category.upper()} - {clean_path}"[:35]
                    tab_created = burp_mcp_client.create_repeater_tab(
                        tab_name=tab_name,
                        target_url=endpoint,
                        raw_http_request=burp_mcp_client.build_raw_http_request(
                            method=task["details"].get("method", "GET"),
                            target_url=endpoint,
                            headers=task["details"].get("headers"),
                            body=task["details"].get("body"),
                        ),
                    )
                    if tab_created:
                        finding_item["burp_repeater_tab"] = tab_name
                        event_bus.emit("terminal_log", {
                            "line": f"\x1b[32m  -> [Burp Repeater] Seeded named tab '{tab_name}'\x1b[0m"
                        })

                    self.repo.record_finding(self.assessment_id, finding_item)

                    # --- Hybrid Graph-RAG Closed-Loop Integration ---
                    endpoint_node_id = f"endpoint:{endpoint}"
                    finding_node_id = f"finding_{h_id}"
                    self.graph.add_endpoint(self.target_domain, endpoint, {"category": category})
                    self.graph.add_finding(endpoint_node_id, finding_node_id, finding_item["name"], finding_item["severity"], details=fp)

                    # Track credential footholds in Attack Graph
                    if any(k in category.lower() for k in ("cred", "login", "auth", "token", "password")):
                        self.graph.add_credential(endpoint_node_id, f"cred_{h_id}", "admin/manager", "default", cred_type="default_login")

                    # Lazy JIT Vector RAG Enrichment for confirmed finding
                    finding_guidance = self.graph.ensure_enriched(f"vuln:{finding_node_id}")

                    # Evaluate Multi-Hop Attack Chaining from Graph
                    active_chains = AttackPathChainingEngine.chain_graph_paths(self.graph)
                    if active_chains:
                        top_chain = active_chains[0]
                        event_bus.emit("terminal_log", {
                            "line": f"\x1b[33m  -> [Attack Graph Chaining] Unlocked: {top_chain['title']} (Blast Radius: {top_chain['blast_radius_score']}/100)\x1b[0m"
                        })

                    # Spawn Targeted Child Escalation Task (Loop-Breaker Protected)
                    if not finding_item.get("escalation_spawned"):
                        finding_item["escalation_spawned"] = True
                        escalation_cat = f"{category}_rce" if "cred" in category.lower() else f"{category}_escalation"
                        self.repo.enqueue_hypothesis(
                            assessment_id=self.assessment_id,
                            endpoint_url=endpoint,
                            category=escalation_cat,
                            priority=10 if "cred" in category.lower() else 8,
                            details={
                                "method": "POST" if "cred" in category.lower() else "GET",
                                "vector_type": "exploit_chain",
                                "chain_ref": active_chains[0]["chain_id"] if active_chains else None,
                            },
                        )

                self.repo.complete_hypothesis(h_id, status="TESTED")
                completed_tasks += 1

            except Exception as e:
                logger.debug(f"[TaskSupervisor] Task execution error on {endpoint}: {e}")
                self.repo.complete_hypothesis(h_id, status="ERROR")

        duration = round(time.time() - start_time, 2)
        findings = self.repo.get_findings(self.assessment_id)
        
        event_bus.emit("terminal_log", {
            "line": f"\x1b[32m[+] [Task Supervisor] Loop completed in {duration}s. {completed_tasks} tasks evaluated | {len(findings)} confirmed findings.\x1b[0m"
        })

        return {
            "assessment_id": self.assessment_id,
            "duration_seconds": duration,
            "tasks_completed": completed_tasks,
            "total_requests": self.total_requests,
            "findings_count": len(findings),
            "findings": findings,
        }


def create_task_supervisor(assessment_id: str, target_domain: str, max_requests: int = 150) -> AutonomousTaskSupervisor:
    """Factory helper for AutonomousTaskSupervisor."""
    return AutonomousTaskSupervisor(assessment_id=assessment_id, target_domain=target_domain, max_requests=max_requests)
