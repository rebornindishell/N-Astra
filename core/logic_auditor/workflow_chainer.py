"""
Arazzo Stateful Workflow Chaining Engine
========================================
Implements OpenAPI Arazzo specification workflow execution primitives:
1. Declarative multi-step API sequences and prerequisite resolution (DAG).
2. Runtime expression resolution ($steps.<id>.outputs.<path>, $inputs.<name>).
3. Cross-identity persona switching for stateful authorization (BOLA/IDOR/BFLA) testing.
4. Universal verification oracle integration across multi-hop transactions.

Strictly adheres to AGENTS.md Invariants:
- Zero hardcoded target routes or static entity words.
- Dynamic runtime expression extraction from live wire responses.
- Schema-driven, target-agnostic state machine.
"""

import re
import logging
from typing import Any, Callable, Dict, List, Optional, Set, Union
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.workflow_chainer")


class ArazzoExpressionResolver:
    """
    Evaluates OpenAPI Arazzo runtime expressions:
    - $steps.<step_id>.outputs.<field_path>
    - $steps.<step_id>.response.body.<field_path>
    - $steps.<step_id>.response.headers.<header_name>
    - $inputs.<parameter_name>
    """

    EXPR_PATTERN = re.compile(r"\{\s*(\$steps\.[a-zA-Z0-9_\.]+|\$inputs\.[a-zA-Z0-9_\.]+)\s*\}")

    @staticmethod
    def _get_nested(obj: Any, path: List[str]) -> Any:
        current = obj
        for part in path:
            if current is None:
                return None
            if isinstance(current, dict):
                current = current.get(part)
            elif isinstance(current, (list, tuple)):
                try:
                    idx = int(part)
                    current = current[idx]
                except (ValueError, IndexError):
                    return None
            elif hasattr(current, part):
                current = getattr(current, part)
            else:
                return None
        return current

    def resolve(self, expression: str, context: Dict[str, Any]) -> Any:
        if not isinstance(expression, str):
            return expression

        expr = expression.strip()
        if expr.startswith("{") and expr.endswith("}"):
            expr = expr[1:-1].strip()

        if expr.startswith("$inputs."):
            input_key = expr[len("$inputs."):]
            return self._get_nested(context.get("inputs", {}), input_key.split("."))

        if expr.startswith("$steps."):
            parts = expr[len("$steps."):].split(".")
            if len(parts) < 2:
                return None
            step_id = parts[0]
            step_data = context.get("steps", {}).get(step_id, {})
            remainder = parts[1:]
            return self._get_nested(step_data, remainder)

        return expression

    def interpolate_string(self, template: str, context: Dict[str, Any]) -> str:
        if not isinstance(template, str):
            return template

        def replacer(match):
            val = self.resolve(match.group(1), context)
            return str(val) if val is not None else ""

        return self.EXPR_PATTERN.sub(replacer, template)

    def resolve_data(self, data: Any, context: Dict[str, Any]) -> Any:
        if isinstance(data, str):
            s = data.strip()
            if s.startswith("$steps.") or s.startswith("$inputs."):
                return self.resolve(s, context)
            if self.EXPR_PATTERN.fullmatch(s):
                m = self.EXPR_PATTERN.fullmatch(s)
                return self.resolve(m.group(1), context)
            return self.interpolate_string(data, context)
        elif isinstance(data, dict):
            return {k: self.resolve_data(v, context) for k, v in data.items()}
        elif isinstance(data, list):
            return [self.resolve_data(item, context) for item in data]
        return data


class ArazzoStep(BaseModel):
    step_id: str
    operation_id: str
    url: str
    method: str = "GET"
    parameters: Dict[str, Any] = Field(default_factory=dict)
    request_body: Optional[Any] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    identity: str = "default_user"
    depends_on: List[str] = Field(default_factory=list)
    output_mappings: Dict[str, str] = Field(default_factory=dict)
    success_criteria: Optional[Dict[str, Any]] = None


class ArazzoWorkflow(BaseModel):
    workflow_id: str
    description: str = ""
    inputs: Dict[str, Any] = Field(default_factory=dict)
    steps: List[ArazzoStep] = Field(default_factory=list)


class ArazzoWorkflowEngine:
    """
    Executes DAG-ordered multi-step Arazzo workflows with runtime parameter
    binding and cross-identity context execution.
    """

    def __init__(self, executor: Optional[Callable] = None):
        self.resolver = ArazzoExpressionResolver()
        self.executor = executor

    def validate_workflow_dag(self, workflow: ArazzoWorkflow) -> List[ArazzoStep]:
        """
        Validates dependency relationships using topological sort.
        Detects circular dependencies and returns sorted steps.
        """
        step_map = {step.step_id: step for step in workflow.steps}
        adj = {step.step_id: set(step.depends_on) for step in workflow.steps}

        visited = {}  # 0: unvisited, 1: visiting, 2: visited
        order = []

        def dfs(node):
            if visited.get(node) == 1:
                raise ValueError(f"Circular dependency detected in Arazzo workflow on step: {node}")
            if visited.get(node) == 2:
                return
            visited[node] = 1
            for dep in adj.get(node, []):
                if dep not in step_map:
                    raise ValueError(f"Step '{node}' depends on unknown prerequisite step: '{dep}'")
                dfs(dep)
            visited[node] = 2
            order.append(step_map[node])

        for s_id in step_map:
            if visited.get(s_id) != 2:
                dfs(s_id)

        return order

    async def execute_workflow(
        self,
        workflow: ArazzoWorkflow,
        initial_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Executes an Arazzo workflow in topological dependency order.
        """
        ordered_steps = self.validate_workflow_dag(workflow)

        context: Dict[str, Any] = {
            "inputs": dict(workflow.inputs),
            "steps": {},
        }
        if initial_context:
            context["inputs"].update(initial_context.get("inputs", {}))

        step_results: Dict[str, Any] = {}

        for step in ordered_steps:
            # 1. Resolve dynamic URL, parameters, body, and headers
            resolved_url = self.resolver.interpolate_string(step.url, context)
            resolved_params = self.resolver.resolve_data(step.parameters, context)
            resolved_body = self.resolver.resolve_data(step.request_body, context)
            resolved_headers = self.resolver.resolve_data(step.headers, context)

            # 2. Execute step probe
            if self.executor is not None:
                import inspect
                sig = inspect.signature(self.executor)
                kwargs = {}
                if "headers" in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
                    kwargs["headers"] = resolved_headers
                elif "resolved_headers" in sig.parameters:
                    kwargs["resolved_headers"] = resolved_headers

                resp = await self.executor(
                    step=step,
                    resolved_url=resolved_url,
                    resolved_params=resolved_params,
                    resolved_body=resolved_body,
                    identity=step.identity,
                    **kwargs,
                )
            else:
                resp = {"status": 200, "body": {}}

            # 3. Extract mapped outputs from response
            step_outputs = {}
            for out_name, out_path in step.output_mappings.items():
                if out_path.startswith("body."):
                    val = self.resolver._get_nested(resp.get("body", {}), out_path[len("body."):].split("."))
                elif out_path.startswith("headers."):
                    val = self.resolver._get_nested(resp.get("headers", {}), out_path[len("headers."):].split("."))
                else:
                    val = self.resolver._get_nested(resp, out_path.split("."))
                step_outputs[out_name] = val

            context["steps"][step.step_id] = {
                "outputs": step_outputs,
                "response": {
                    "status": resp.get("status"),
                    "headers": resp.get("headers", {}),
                    "body": resp.get("body", {}),
                }
            }
            step_results[step.step_id] = resp

        return {
            "workflow_id": workflow.workflow_id,
            "success": True,
            "step_results": step_results,
            "context": context,
        }
