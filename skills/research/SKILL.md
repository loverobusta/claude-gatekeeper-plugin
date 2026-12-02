---
name: research
description: Deep research or heavy reasoning (competitors, libraries and services, evidence, architecture, data model, hard bugs), run on a large model in a separate helper. Run as /gatekeeper:research <topic>.
argument-hint: "<research topic or hard question>"
model: opus
context: fork
agent: researcher
disable-model-invocation: true
---

Research this for the project and report back: $ARGUMENTS

1. Read the project's README, CLAUDE.md and relevant docs and code first, so the research fits the project and its rules.
2. Search widely and use primary sources. Every outside claim needs a link. Never invent numbers; mark gaps `[evidence needed: …]`.
3. Return:
   - **Answer**: 3–5 lines
   - **Findings**: bullets with sources
   - **What this means for the project**: concrete changes or decisions
   - **Open questions**
4. Use `{{PLACEHOLDER}}` names for any credentials, and never read secret files.
