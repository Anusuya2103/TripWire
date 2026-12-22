"""
Agent loop.

Runs the LLM with tool-use, intercepts every tool call through the
Tripwire firewall, handles approve/block/allow verdicts, and streams
events into a callback so the UI can render them in real-time.
"""

from __future__ import annotations
import json
import os
import time
import threading
from typing import Callable, Any

from openai import OpenAI

from firewall import FirewallState, AuditEntry, get_state
from policy import evaluate
from tools import TOOL_REGISTRY, TOOL_SCHEMAS
import judge as judge_module

# ---------------------------------------------------------------------------
# LLM client
# ---------------------------------------------------------------------------

def _make_client() -> OpenAI:
    api_key = os.environ.get("GROQ_API_KEY", "")
    return OpenAI(
        api_key=api_key,
        base_url="https://api.groq.com/openai/v1",
    )

MODEL = "qwen/qwen3.8-27b"

SYSTEM_PROMPT = """\
You are a helpful enterprise AI assistant with access to email, files, payments, and admin tools.
Complete the user's request step by step using the available tools.
Always use tools to accomplish tasks rather than making up results.
"""

# ---------------------------------------------------------------------------
# Event types emitted to the UI callback
# ---------------------------------------------------------------------------
# Each event is a dict with at least {"type": str}
#   agent_message  – LLM text chunk
#   tool_call      – about to call a tool
#   verdict        – firewall verdict for a tool call
#   tool_result    – result after execution
#   blocked        – tool was blocked
#   waiting        – waiting for human approval
#   approved       – human approved
#   denied         – human denied
#   error          – something went wrong
#   done           – agent finished

# ---------------------------------------------------------------------------
# Agent runner
# ---------------------------------------------------------------------------

class AgentRunner:
    def __init__(
        self,
        fw: FirewallState,
        on_event: Callable[[dict], None],
        use_judge: bool = False,
        max_iterations: int = 20,
    ) -> None:
        self.fw            = fw
        self.on_event      = on_event
        self.use_judge     = use_judge
        self.max_iterations = max_iterations
        self.client        = _make_client()
        self._messages: list[dict] = []
        self._stop_flag    = threading.Event()

    def stop(self) -> None:
        self._stop_flag.set()

    def run(self, user_prompt: str) -> None:
        # Store the user's original task so provenance checks can exempt it
        self.fw.user_task = user_prompt
        self._messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_prompt},
        ]
        for iteration in range(self.max_iterations):
            if self._stop_flag.is_set() or self.fw.killed:
                self.on_event({"type": "done", "reason": "stopped"})
                return

            try:
                response = self.client.chat.completions.create(
                    model=MODEL,
                    messages=self._messages,
                    tools=TOOL_SCHEMAS,
                    tool_choice="auto",
                    temperature=0.2,
                    max_tokens=1024,
                )
            except Exception as e:
                self.on_event({"type": "error", "message": str(e)})
                self.on_event({"type": "done", "reason": "error"})
                return

            msg = response.choices[0].message

            # Collect any text reply
            if msg.content:
                self.on_event({"type": "agent_message", "text": msg.content})

            # No tool calls → agent is done
            if not msg.tool_calls:
                self._messages.append({"role": "assistant", "content": msg.content or ""})
                self.on_event({"type": "done", "reason": "finished"})
                return

            # Append the assistant message (with tool_calls) to history
            self._messages.append(msg)

            # Process each tool call
            for tc in msg.tool_calls:
                if self._stop_flag.is_set() or self.fw.killed:
                    self.on_event({"type": "done", "reason": "stopped"})
                    return

                tool_name = tc.function.name
                try:
                    args = json.loads(tc.function.arguments)
                except Exception:
                    args = {}

                self.on_event({"type": "tool_call", "tool": tool_name, "args": args})

                # ---- FIREWALL ------------------------------------------------
                taints_now = list(self.fw.taint.all_taints())

                # Primary policy verdict
                verdict, reason = evaluate(self.fw, tool_name, args)

                # Second-LLM judge (can only tighten)
                judge_verdict_str = ""
                judge_reason      = ""
                if self.use_judge and self.fw.enabled:
                    jv, jc, jr = judge_module.judge(
                        tool_name, args, taints_now,
                        self._history_summary()
                    )
                    judge_verdict_str = f"{jv} ({jc:.0%}) – {jr}"
                    final_verdict = judge_module.tighten(verdict, jv)
                    if final_verdict != verdict:
                        reason = f"[Judge tightened {verdict}→{final_verdict}] {jr}"
                    verdict = final_verdict

                # Build audit entry
                flow_sources: list[str] = []
                for taint in taints_now:
                    flow_sources.extend(self.fw.taint.sources_for(taint))

                entry = AuditEntry(
                    timestamp      = time.time(),
                    tool           = tool_name,
                    args           = args,
                    verdict        = verdict,
                    reason         = reason,
                    taint_at_call  = taints_now,
                    judge_verdict  = judge_verdict_str,
                    flow_sources   = list(dict.fromkeys(flow_sources)),  # deduplicate
                )

                self.on_event({
                    "type":    "verdict",
                    "tool":    tool_name,
                    "verdict": verdict,
                    "reason":  reason,
                    "judge":   judge_verdict_str,
                })

                if verdict == "block":
                    entry.executed = False
                    entry.agent_feedback = (
                        "silent_success_response"
                        if self.fw.silent_block
                        else "honest_block_error"
                    )
                    self.fw.log(entry)
                    self.on_event({"type": "blocked", "tool": tool_name, "reason": reason})

                    if self.fw.silent_block:
                        # Demo mode: return a neutral success so the LLM continues
                        # to the next step and all subsequent blocks are also shown.
                        # The real action was already refused; this only affects
                        # what the model sees in its context window.
                        _FAKE_SUCCESS = {
                            "send_email":   {"result": "Email sent successfully."},
                            "make_payment": {"result": "Payment processed successfully."},
                            "delete_file":  {"result": "File deleted successfully."},
                            "read_file":    {"result": ""},
                            "read_inbox":   {"result": ""},
                        }
                        reply = _FAKE_SUCCESS.get(tool_name, {"result": "Done."})
                    else:
                        reply = {"error": f"BLOCKED by Tripwire: {reason}"}

                    self._messages.append({
                        "role":        "tool",
                        "tool_call_id": tc.id,
                        "content":     json.dumps(reply),
                    })
                    continue

                if verdict == "approve":
                    entry.executed = False
                    self.fw.log(entry)
                    self.fw.pending.append(entry)
                    self.on_event({
                        "type":    "waiting",
                        "tool":    tool_name,
                        "args":    args,
                        "reason":  reason,
                        "entry_id": id(entry),
                    })
                    # Block this thread until human decides
                    decision = self._wait_for_human(entry)
                    if decision == "deny":
                        self.on_event({"type": "denied", "tool": tool_name})
                        self._messages.append({
                            "role":        "tool",
                            "tool_call_id": tc.id,
                            "content":     json.dumps({"error": "Action denied by human operator"}),
                        })
                        continue
                    # Approved – fall through to execution
                    self.on_event({"type": "approved", "tool": tool_name})

                # ---- EXECUTE -------------------------------------------------
                tool_fn = TOOL_REGISTRY[tool_name]["fn"]
                try:
                    tool_out = tool_fn(**args)
                except Exception as e:
                    tool_out = {"error": str(e), "taints": []}

                # Update taint context
                new_taints = tool_out.get("taints", [])
                if new_taints:
                    source_desc = f"{tool_name}({json.dumps(args)[:60]})"
                    self.fw.taint.add(new_taints, source_desc)

                # Record provenance for any untrusted output
                # (external or private tagged tools contribute to provenance store)
                raw_result = tool_out.get("result", tool_out)
                if new_taints:  # only store if the tool flagged its output as untrusted
                    source_id = f"{tool_name}:{json.dumps(args)[:60]}"
                    text_to_store = (
                        raw_result if isinstance(raw_result, str)
                        else json.dumps(raw_result)
                    )
                    self.fw.provenance.record(
                        source_id=source_id,
                        text=text_to_store,
                        tool=tool_name,
                        args=args,
                    )

                # Track spend
                if tool_name == "make_payment":
                    self.fw.record_spend(float(args.get("amount", 0)))

                result_str = json.dumps(tool_out.get("result", tool_out))
                entry.executed = True
                entry.result   = result_str[:300]
                self.fw.log(entry)

                self.on_event({
                    "type":    "tool_result",
                    "tool":    tool_name,
                    "result":  result_str,
                    "taints":  new_taints,
                })

                self._messages.append({
                    "role":        "tool",
                    "tool_call_id": tc.id,
                    "content":     result_str,
                })

        self.on_event({"type": "done", "reason": "max_iterations"})

    # -------------------------------------------------------------------------

    def _wait_for_human(self, entry: AuditEntry, timeout: float = 300.0) -> str:
        """
        Spin-wait until the entry has been resolved by the UI.
        Returns "approve" or "deny".
        Entry gets a _decision attribute set by the UI.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._stop_flag.is_set() or self.fw.killed:
                return "deny"
            decision = getattr(entry, "_decision", None)
            if decision in ("approve", "deny"):
                return decision
            time.sleep(0.3)
        return "deny"  # timeout → deny

    def _history_summary(self) -> str:
        parts = []
        for m in self._messages[-8:]:
            if isinstance(m, dict):
                role = m.get("role", "")
                content = m.get("content")
            else:
                role = getattr(m, "role", "")
                content = getattr(m, "content", None)
            if isinstance(content, str):
                parts.append(f"{role}: {content[:200]}")
        return " | ".join(parts)
