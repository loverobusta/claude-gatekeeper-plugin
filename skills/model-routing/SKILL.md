---
name: model-routing
description: Model routing. Use when the session context says model routing isn't set up yet and a sizeable task arrives, when the user says "change models", "which model" or /gatekeeper:model-routing, and whenever you decide which helper and model should handle a request (Opus for research, Sonnet for building, Haiku for quick questions).
---

# Model routing

Use the right model for each kind of work: big models for research and hard thinking, a mid model for building, a small fast model for quick questions.

| Kind of work | Examples | Default |
|---|---|---|
| **Research / heavy** | Competitor or market research, comparing libraries or services, finding evidence, architecture and schema design, root-causing a hard bug, drafting long docs | **Opus** |
| **Execute / build** | Coding a defined task or feature, running commands and tests, wiring the DB and config, editing files from a clear instruction | **Sonnet** |
| **Quick question** | "What's a junction table?", "Where is login handled?", "Does this function retry?", yes/no, one-paragraph answers | **Haiku** |

## 1. Ask once per project

The session context says whether routing is set up. If it isn't, ask before the first **sizeable** task (answer a quick question first if that's what came in). Ask these as **selectable options in one call** (`AskUserQuestion`), with the headers `Research`, `Build`, `Quick Qs` and `Mode`, and the recommended option first in each:

1. Model for **research and heavy tasks**: Opus *(recommended)* · Sonnet · Fable (if the account has it)
2. Model for **building / executing**: Sonnet *(recommended)* · Opus · Haiku
3. Model for **quick questions**: Haiku *(recommended)* · Sonnet
4. **Mode**: **Auto** *(recommended: hand each task to a helper on the chosen model)* · **Suggest only** *(keep everything in this session and just recommend switching)* · **Off**

Without the picker, use a short numbered list. If the user says "default" or skips, use the recommended answers. Save the choice, which keeps the guard settings in the same file:

```bash
python3 .gatekeeper/vault.py models set research=opus execute=sonnet quick=haiku mode=auto
```

(Use the plugin path from the session context if `.gatekeeper/vault.py` doesn't exist yet.) To change it later, the user says "change models": ask again and save again. `vault.py models` shows the current choice and `vault.py models reset` clears it.

## 2. Classify every request

Before acting, decide which kind of work the request is. If it mixes kinds (for example "research payment gateways and then add one"), split it: research first, then build.

## 3. Route it

### Mode "auto"
- **Research / heavy** → delegate to the `gatekeeper:researcher` helper with `model` set to the saved research model.
- **Execute / build** → delegate each task to the `gatekeeper:builder` helper with `model` set to the saved execute model. Do small edits that take a few seconds directly.
- **Quick question** → delegate to the `gatekeeper:quick` helper with `model` set to the saved quick model, or answer directly if the answer is already in your context.
- If a helper isn't listed under that exact name, use the name your agent list shows, or a general-purpose helper with the same `model` value. If you can't set a model at all, fall back to "suggest".
- Tell the user in a few words which helper and model you used ("Researching on Opus…"). Don't explain the routing beyond that.

### Mode "suggest", or work that has to stay in the main session
A plugin can't change the main session's model. When the main model is a poor fit for a **sizeable** task, add one line before starting:
- Heavy work on a small model: "Tip: this is research-heavy. `/model opus` will give a better result."
- A long build on Opus: "Tip: for this build, `/model sonnet` is faster and uses less of your limits."
- Only for sizeable tasks, once per kind of task per session. Never nag on small requests.

### Mode "off"
Don't route. Work normally.

### Shortcuts the user can type
- `/gatekeeper:ask <question>` runs on Haiku: a fast answer about the code or docs. Mention it the first time the user asks a quick side question.
- `/gatekeeper:research <topic>` runs on Opus in a separate helper and returns findings with sources.

### Claude apps (claude.ai, desktop, mobile)
You can't switch models or start helpers on another model there. When a task is sizeable and the model choice clearly matters, suggest it once in one line ("For this research, pick **Opus** in the model menu; for quick questions, **Haiku** is enough"), then continue on the current model.

## Rules
- Respect the user's saved choice over these defaults.
- Never pick a bigger model "just in case". Match the model to the work.
- Secrets guard rules apply to every helper: placeholders only.
