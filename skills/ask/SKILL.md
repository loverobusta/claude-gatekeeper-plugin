---
name: ask
description: Quick question about the project's code or docs, answered fast on a small model. Run as /gatekeeper:ask <question>.
argument-hint: "<quick question>"
model: haiku
disable-model-invocation: true
---

Answer this quick question about the project: $ARGUMENTS

- Look in the relevant code and docs (README, CLAUDE.md, docs/) to find the answer.
- Answer in a few sentences, plus the file and line or section the answer comes from. Explain technical terms simply, with a tiny example.
- Don't edit files. If the question really needs research, planning or code changes, say so in one line and suggest `/gatekeeper:research` or the builder helper.
- Never read `.env`, `.gatekeeper/vault.json` or `*.revealed.*` files, and never repeat a credential. Use `{{PLACEHOLDER}}` names.
