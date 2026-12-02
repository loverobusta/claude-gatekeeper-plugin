---
name: model-routing
description: Model routing details. Use only when the session context says routing is auto or suggest and you're unsure how to route a request, or when the user says "change models" or "set up model routing".
user-invocable: false
---

# Model routing

| Work | Examples | Default |
|---|---|---|
| Research / heavy | comparing options, evidence, architecture, schema design, hard bugs, long docs | Opus |
| Execute / build | coding a defined task, running commands and tests, wiring config | Sonnet |
| Quick question | "what's a junction table?", "where is login handled?", yes/no | Haiku |

## Setup ("change models")

Ask in one `AskUserQuestion` call, headers `Research`, `Build`, `Quick Qs`, `Mode`, recommended first: Opus · Sonnet; Sonnet · Opus · Haiku; Haiku · Sonnet; Auto · Suggest only · Off. "Default" or a skip means the recommended answers. Save with:

```bash
python3 .gatekeeper/vault.py models set research=opus execute=sonnet quick=haiku mode=auto
```

## Routing

Classify each request first. Split mixed requests: research first, then build.

- **auto:** research goes to `gatekeeper:researcher`, build to `gatekeeper:builder` (do tiny edits directly), quick questions to `gatekeeper:quick` (or answer directly). Pass `model` set to the saved model. If a helper isn't listed, use a general-purpose helper with the same `model`. If you can't set a model, behave as in suggest. Name the helper and model in a few words.
- **suggest:** stay in this session. For a sizeable task on a poorly matched model, add one line suggesting `/model <name>`. Do this once per kind of task, never for small requests.
- **off:** don't route.

Respect the user's saved choice, and never pick a bigger model just in case.
