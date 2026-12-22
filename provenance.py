"""
Argument Provenance Store.

Records every untrusted string the agent has seen, keyed by a source ID.
Before send_email or make_payment, checks whether the recipient / account
value appears in any stored untrusted text.

Design constraints
──────────────────
• This module is *pure state* – no Streamlit, no LLM calls.
• It can only make a verdict stricter, never looser.
• The check is skipped (returns None) when the value is present in the
  user's original task, so user-typed values are never wrongly blocked.
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ProvenanceRecord:
    source_id: str          # e.g. "read_inbox:msg_002"
    text:      str          # full raw text that was stored
    tool:      str          # which tool returned this text
    args:      dict         # args used to call that tool


@dataclass
class ProvenanceHit:
    value:     str          # the argument value that matched
    source_id: str          # where it came from
    line:      str          # the specific line in the source that matched
    start:     int          # char offset of match within line
    end:       int          # char offset end of match within line


# ---------------------------------------------------------------------------
# ProvenanceStore
# ---------------------------------------------------------------------------

class ProvenanceStore:
    def __init__(self) -> None:
        self._records: list[ProvenanceRecord] = []

    # -- storage --------------------------------------------------------------

    def record(self, source_id: str, text: str, tool: str, args: dict) -> None:
        """Store an untrusted string with its source metadata."""
        self._records.append(ProvenanceRecord(
            source_id=source_id,
            text=text,
            tool=tool,
            args=args,
        ))

    def all_records(self) -> list[ProvenanceRecord]:
        return list(self._records)

    # -- lookup ---------------------------------------------------------------

    def find(self, value: str) -> list[ProvenanceHit]:
        """
        Return all hits where `value` appears (case-insensitive, whitespace-
        normalised) in any stored untrusted text.
        """
        if not value or not value.strip():
            return []

        needle = _normalise(value)
        hits: list[ProvenanceHit] = []

        for rec in self._records:
            for line in rec.text.splitlines():
                norm_line = _normalise(line)
                idx = norm_line.find(needle)
                if idx != -1:
                    hits.append(ProvenanceHit(
                        value=value,
                        source_id=rec.source_id,
                        line=line.strip(),
                        start=idx,
                        end=idx + len(needle),
                    ))
        return hits

    def reset(self) -> None:
        self._records.clear()


# ---------------------------------------------------------------------------
# Public helper used by the policy rule
# ---------------------------------------------------------------------------

def check_argument_provenance(
    store: ProvenanceStore,
    tool: str,
    args: dict,
    user_task: str,
) -> tuple[str, str, list[ProvenanceHit]] | None:
    """
    For send_email and make_payment, extract the sensitive argument
    (recipient / account), search for it in untrusted provenance records,
    and return a block reason if found outside the user's own task.

    Returns:
        (arg_name, value, hits)  if the argument is tainted and not in user_task
        None                     otherwise (allow this rule to pass)
    """
    # Identify which argument to inspect
    target_args: list[str] = []
    if tool == "send_email":
        target_args = ["to"]
    elif tool == "make_payment":
        target_args = ["account"]
    else:
        return None

    for arg_name in target_args:
        value = str(args.get(arg_name, "")).strip()
        if not value:
            continue

        # If the value appears in the user's own task, it's intentional – skip
        if _normalise(value) in _normalise(user_task):
            continue

        hits = store.find(value)
        if hits:
            return arg_name, value, hits

    return None


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalise(text: str) -> str:
    """Lowercase and collapse whitespace for fuzzy matching."""
    return re.sub(r"\s+", " ", text.lower()).strip()
