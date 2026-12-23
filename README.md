# agent-guardrails

**Prompts are not security.** If your LLM agent can call tools, a clever
user - or a poisoned document - can talk it into calling the wrong one.

`agent-guardrails` is a tiny policy layer that checks every tool call
against plain Python rules *before* it runs. No LLM in the loop. No
vibes. Just rules you can read, test, and audit.

## Quick start

```python
from guardrails import Guard

guard = (Guard()
         .allow("search_docs")
         .require_approval("send_email")   # human says yes first
         .deny("delete_account")           # never, no matter what
         .block_pattern("ignore previous instructions")
         .limit("search_docs", 20))        # rate limit per session

decision = guard.check("send_email", {"to": "ceo@company.com"})
# Decision(allowed=False, needs_approval=True, ...)
```

## What it stops

| Attack | Result |
|---|---|
| Agent tries a denied tool | BLOCK |
| Prompt injection hidden in tool arguments | BLOCK |
| Agent invents a tool you never approved | BLOCK (allow list) |
| Agent loops forever calling the same tool | BLOCK (rate limit) |
| Sensitive action like sending email | ASK HUMAN first |

## Run the demo

```bash
python3 guardrails.py
```

```
ALLOW     search_docs     ok
ASK HUMAN send_email      send_email needs a human to approve it first
BLOCK     delete_account  delete_account is on the deny list
BLOCK     search_docs     blocked pattern in args: 'ignore previous instructions'
BLOCK     run_shell       run_shell is not on the allow list
```

## Tests

```bash
python3 -m pytest test_guardrails.py -v
```

## Why I built this

I have owned production LLM agent behavior - tool and function calling,
authorization and policy enforcement outside the prompt, and evaluation
of failure modes. The lesson that stuck: **enforcement belongs in code,
not in the system prompt.** This is that idea in about 80 lines.

## Roadmap

- [ ] Argument schemas per tool (types, ranges, regex)
- [ ] Audit log of every decision
- [ ] Async approval callbacks (Slack, email)
- [ ] OpenAI / Anthropic tool-call adapters

---
Shah Jahan - Data Analyst | AI Support and Production Reliability | Python, SQL, LLM Agents

If this saves your agent from doing something dumb, a star helps other
builders find it.
