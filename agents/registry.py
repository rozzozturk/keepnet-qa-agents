from __future__ import annotations

from typing import Iterable, List, Optional

from agents.auth_agent import AuthRegressionAgent
from agents.contract_agent import OpenApiContractAgent
from agents.scenario_agent import OpenApiScenarioAgent


def list_agents() -> List[object]:
    return [
        OpenApiContractAgent(),
        AuthRegressionAgent(),
        OpenApiScenarioAgent(),
    ]


def select_agents(names: Optional[Iterable[str]] = None) -> List[object]:
    all_agents = list_agents()
    if not names:
        return all_agents

    wanted = {n.strip().lower() for n in names if n.strip()}
    if not wanted:
        return all_agents

    selected: List[object] = []
    for a in all_agents:
        if getattr(a, "name", "").lower() in wanted:
            selected.append(a)
    return selected
