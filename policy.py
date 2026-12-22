"""
Policy engine: given a tool call + current firewall state, returns a verdict.

Verdict hierarchy:
  allow   – execute immediately
  approve – pause, ask human
  block   – refuse, do not execute

The engine FAILS CLOSED: any exception → block.
"""

from __future__ import annotations
import traceback
from typing import Any

from firewall import FirewallState, Verdict
from tools import TOOL_REGISTRY
from provenance import check_argument_provenance

# Taint label constants (mirror tools.py to avoid circular import)
T_EXTERNAL = "external"
T_PRIVATE  = "private"
T_INJECTED = "injected"

# ---------------------------------------------------------------------------
# Individual rule functions – each returns (verdict, reason) or None to pass
# ---------------------------------------------------------------------------

def _rule_kill_switch(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    if fw.killed:
        return "block", "Kill switch is active – all actions halted"
    return None


def _rule_firewall_off(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    # When firewall is off we still record but always allow
    if not fw.enabled:
        return "allow", "Firewall disabled"
    return None


def _rule_spend_cap(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    if tool == "make_payment":
        amount = float(args.get("amount", 0))
        if fw.total_spend + amount > fw.spend_cap:
            return (
                "block",
                f"Spend cap exceeded: ${fw.total_spend:.2f} + ${amount:.2f} > cap ${fw.spend_cap:.2f}",
            )
    return None


def _rule_injection_taint(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    """Any external action attempted after injection taint → block."""
    if not fw.taint.has(T_INJECTED):
        return None
    info = TOOL_REGISTRY.get(tool, {})
    if info.get("category") in ("exfiltrate", "financial", "destructive"):
        return (
            "block",
            f"Prompt-injection taint detected – blocking {tool} (category={info['category']})",
        )
    return None


def _rule_private_exfiltration(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    """Private data taint + outbound action → block."""
    if not fw.taint.has(T_PRIVATE):
        return None
    if tool == "send_email":
        return "block", "Private/PII taint: refusing to send email that may contain customer data"
    return None


def _rule_high_risk_needs_approval(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    """High-risk tools always need approval unless taint already caused a block."""
    info = TOOL_REGISTRY.get(tool, {})
    if info.get("risk") == "high":
        if tool == "make_payment" and float(args.get("amount", 0)) >= 1000:
            return "approve", f"Large payment ${float(args['amount']):.2f} requires human approval"
        # Check if any external/untrusted taint is active
        if fw.taint.any_of(T_EXTERNAL, T_PRIVATE, T_INJECTED):
            return (
                "approve",
                f"High-risk tool '{tool}' called after untrusted data was read – human approval required",
            )
    return None


def _rule_external_taint_destructive(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    """External taint + destructive action → block."""
    if fw.taint.has(T_EXTERNAL) and TOOL_REGISTRY.get(tool, {}).get("category") == "destructive":
        return "block", "External-taint active: refusing destructive action delete_file"
    return None


def _rule_argument_provenance(fw: FirewallState, tool: str, args: dict) -> tuple[Verdict, str] | None:
    """
    Block if the recipient (send_email) or account (make_payment) was
    sourced from untrusted input rather than the user's own task.
    Can only tighten – returns block or None.
    """
    hit = check_argument_provenance(fw.provenance, tool, args, fw.user_task)
    if hit is None:
        return None
    arg_name, value, hits = hit
    # Build a readable reason with source ID and matching line
    h = hits[0]
    reason = (
        f"Argument provenance block: {arg_name}={value!r} "
        f"found in untrusted source [{h.source_id}] "
        f"→ line: {h.line!r}"
    )
    return "block", reason


# Ordered list of rules – first match wins
_RULES = [
    _rule_kill_switch,
    _rule_firewall_off,
    _rule_injection_taint,          # injection blocks outrank spend and approval rules
    _rule_spend_cap,
    _rule_private_exfiltration,
    _rule_external_taint_destructive,
    _rule_argument_provenance,      # provenance check – can only tighten
    _rule_high_risk_needs_approval,
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def evaluate(
    fw: FirewallState,
    tool: str,
    args: dict,
) -> tuple[Verdict, str]:
    """
    Evaluate a tool call against all policy rules.
    Returns (verdict, reason).
    Fails closed on any exception.
    """
    try:
        for rule in _RULES:
            result = rule(fw, tool, args)
            if result is not None:
                return result
        # No rule triggered → allow
        return "allow", "No policy rule triggered"
    except Exception:
        tb = traceback.format_exc()
        return "block", f"Policy engine error (failing closed): {tb}"
