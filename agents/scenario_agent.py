from __future__ import annotations

from typing import Any, Dict, List

from agents.types import AgentResult
from openapi_loader import iter_operations


class OpenApiScenarioAgent:
    name = "openapi-scenario"

    def run(self, ctx) -> AgentResult:
        scenarios: Dict[str, List[Dict[str, Any]]] = {}

        for op in iter_operations(ctx.openapi_spec):
            operation = op["operation"]
            meta = operation.get("x-qa-scenario")
            if not meta:
                continue

            entries = meta if isinstance(meta, list) else [meta]
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("name") or entry.get("scenario")
                if not name:
                    continue
                step = entry.get("step") or operation.get("operationId") or f"{op['method'].upper()} {op['path']}"
                order = int(entry.get("order", 1000))
                scenarios.setdefault(name, []).append(
                    {
                        "order": order,
                        "step": step,
                        "method": op["method"].upper(),
                        "path": op["path"],
                        "role": entry.get("role"),
                        "extract": entry.get("extract", {}),
                        "use": entry.get("use", {}),
                        "assert": entry.get("assert", {}),
                    }
                )

        # Sort steps per scenario
        for name in scenarios:
            scenarios[name] = sorted(scenarios[name], key=lambda s: s.get("order", 1000))

        stats = {"scenarios": len(scenarios)}
        return AgentResult(agent=self.name, passed=True, findings=[], stats=stats, metadata={"scenarios": scenarios})
