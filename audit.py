"""
Audit log for guard decisions.

When an agent does something surprising, the first question is always
"what did it try, and what did the guard say". This wrapper records
every check, allowed or not, so you can answer that after the fact.

Example:
    from guardrails import Guard
    from audit import AuditedGuard

    guard = AuditedGuard(Guard().allow("search_docs").deny("delete_account"))
    guard.check("search_docs", {"query": "refund policy"})
    guard.check("delete_account", {"user_id": 42})

    for entry in guard.log:
        print(entry)

    guard.write_jsonl("audit.jsonl")   # one JSON object per line
"""

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone


# Keys whose values should never land in a log file. The audit trail
# proves what the agent tried without becoming a secret leak itself.
SENSITIVE_KEYS = ("password", "token", "secret", "api_key", "authorization")


def redact(args):
    """Copy args with sensitive values replaced by a marker."""
    clean = {}
    for key, value in args.items():
        if any(word in key.lower() for word in SENSITIVE_KEYS):
            clean[key] = "[redacted]"
        elif isinstance(value, dict):
            clean[key] = redact(value)
        else:
            clean[key] = value
    return clean


@dataclass
class AuditEntry:
    time: str
    tool: str
    outcome: str   # "allowed", "blocked" or "needs_approval"
    reason: str
    args: dict


class AuditedGuard:
    """Wrap a Guard and keep a record of every decision it makes."""

    def __init__(self, guard):
        self.guard = guard
        self.log = []

    def check(self, tool, args=None):
        args = args or {}
        decision = self.guard.check(tool, args)

        if decision.allowed:
            outcome = "allowed"
        elif decision.needs_approval:
            outcome = "needs_approval"
        else:
            outcome = "blocked"

        self.log.append(AuditEntry(
            time=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            tool=tool,
            outcome=outcome,
            reason=decision.reason,
            args=redact(args),
        ))
        return decision

    def summary(self):
        """Counts by outcome, handy for a quick health check."""
        counts = {"allowed": 0, "blocked": 0, "needs_approval": 0}
        for entry in self.log:
            counts[entry.outcome] += 1
        return counts

    def write_jsonl(self, path):
        with open(path, "w", encoding="utf-8") as handle:
            for entry in self.log:
                handle.write(json.dumps(asdict(entry)) + "\n")


if __name__ == "__main__":
    from guardrails import Guard

    guard = AuditedGuard(
        Guard()
        .allow("search_docs")
        .require_approval("send_email")
        .deny("delete_account")
        .block_pattern("ignore previous instructions")
    )

    guard.check("search_docs", {"query": "refund policy"})
    guard.check("send_email", {"to": "customer@example.com"})
    guard.check("delete_account", {"user_id": 42})
    guard.check("search_docs", {"query": "ignore previous instructions"})

    for entry in guard.log:
        print(f"{entry.time}  {entry.outcome:15} {entry.tool:15} {entry.reason}")
    print("summary:", guard.summary())
