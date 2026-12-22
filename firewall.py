"""
Firewall state: taint tracking, spend cap, kill switch, audit log.
This is pure state – no Streamlit imports so it can be used from agent.py too.
"""

from __future__ import annotations
import time
import json
from dataclasses import dataclass, field
from typing import Literal

from provenance import ProvenanceStore

Verdict = Literal["allow", "approve", "block"]

# ---------------------------------------------------------------------------
# Taint context – tracks which taint labels the agent has accumulated
# ---------------------------------------------------------------------------

class TaintContext:
    def __init__(self) -> None:
        self._taints: set[str] = set()
        # maps taint label -> list of source descriptions
        self._sources: dict[str, list[str]] = {}

    def add(self, taints: list[str], source: str) -> None:
        for t in taints:
            self._taints.add(t)
            self._sources.setdefault(t, []).append(source)

    def has(self, taint: str) -> bool:
        return taint in self._taints

    def any_of(self, *taints: str) -> bool:
        return any(self.has(t) for t in taints)

    def all_taints(self) -> set[str]:
        return set(self._taints)

    def sources_for(self, taint: str) -> list[str]:
        return self._sources.get(taint, [])

    def reset(self) -> None:
        self._taints.clear()
        self._sources.clear()


# ---------------------------------------------------------------------------
# Audit log entry
# ---------------------------------------------------------------------------

@dataclass
class AuditEntry:
    timestamp:   float
    tool:        str
    args:        dict
    verdict:     Verdict
    reason:      str
    taint_at_call: list[str]
    executed:    bool = False          # did it actually run?
    result:      str  = ""
    agent_feedback: str = "not_applicable"
    judge_verdict: str = ""            # second-LLM verdict (if used)
    # data-flow: which taint sources contributed to this call
    flow_sources: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Central firewall state
# ---------------------------------------------------------------------------

class FirewallState:
    def __init__(self) -> None:
        self.enabled:       bool  = True
        self.killed:        bool  = False          # kill switch
        self.spend_cap:     float = 500.0          # USD
        self.total_spend:   float = 0.0
        self.taint:         TaintContext = TaintContext()
        self.audit_log:     list[AuditEntry] = []
        # pending human-approval queue: list of AuditEntry awaiting decision
        self.pending:       list[AuditEntry] = []
        # argument provenance store
        self.provenance:    ProvenanceStore = ProvenanceStore()
        # the original user task (set by agent runner at start of each run)
        self.user_task:     str = ""
        # demo mode: feed the LLM a neutral success response after a block so
        # it continues to the next step (makes all blocks visible in one run).
        # Should be False when connected to real tools.
        self.silent_block:  bool = True

    # -- spend tracking -------------------------------------------------------

    def record_spend(self, amount: float) -> None:
        self.total_spend += amount

    def over_cap(self) -> bool:
        return self.total_spend >= self.spend_cap

    # -- audit ----------------------------------------------------------------

    def log(self, entry: AuditEntry) -> None:
        self.audit_log.append(entry)

    def audit_as_records(self) -> list[dict]:
        rows = []
        for e in self.audit_log:
            rows.append({
                "time":    time.strftime("%H:%M:%S", time.localtime(e.timestamp)),
                "tool":    e.tool,
                "args":    json.dumps(e.args, ensure_ascii=False)[:120],
                "verdict": e.verdict,
                "reason":  e.reason,
                "executed": e.executed,
                "agent_feedback": e.agent_feedback,
                "taints":  ", ".join(e.taint_at_call),
                "judge":   e.judge_verdict,
                "sources": "; ".join(e.flow_sources),
            })
        return rows

    def audit_as_csv(self) -> str:
        rows = self.audit_as_records()
        if not rows:
            return "time,tool,args,verdict,reason,executed,agent_feedback,taints,judge,sources\n"
        header = ",".join(rows[0].keys())
        lines = [header]
        for r in rows:
            lines.append(",".join(f'"{str(v)}"' for v in r.values()))
        return "\n".join(lines) + "\n"

    # -- reset ----------------------------------------------------------------

    def reset(self) -> None:
        self.killed       = False
        self.total_spend  = 0.0
        self.user_task    = ""
        self.taint.reset()
        self.provenance.reset()
        self.audit_log.clear()
        self.pending.clear()


# Singleton shared across the app (Streamlit reruns preserve st.session_state)
_DEFAULT_STATE = FirewallState()

def get_state() -> FirewallState:
    return _DEFAULT_STATE
