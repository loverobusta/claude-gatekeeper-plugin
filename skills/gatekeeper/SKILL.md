---
name: gatekeeper
description: Set up Gatekeeper in this project and choose model routing. Run as /gatekeeper right after installing the plugin, or any time to change the models.
disable-model-invocation: true
---

# /gatekeeper: setup and model routing

The user just ran `/gatekeeper`. Do these steps in order. **Don't write any text before step 2's question:** the questions are the first thing the user sees.

## 1. Set up silently

`vault.py` lives at `.gatekeeper/vault.py` in the project. If that file doesn't exist, use the full `vault.py` path given in the Gatekeeper session context instead. If neither is available, use `${CLAUDE_PLUGIN_ROOT}/scripts/vault.py`. Call that path `VAULT` below.

- If `.gatekeeper/` doesn't exist, run `python3 VAULT init`.
- Run `python3 VAULT models` to read the saved choice, if any.

## 2. Ask the model-routing questions immediately

Make **one** `AskUserQuestion` call with these four questions. Use exactly these headers. Put the recommended option first, with "(recommended)" in its label. If a choice is already saved, add " (current)" to that option's label.

| Header | Question | Options |
|---|---|---|
| `Research` | Which model should handle research and heavy tasks (comparing options, architecture, hard bugs, long docs)? | Opus (recommended) · Sonnet · Fable (only if the account has it) |
| `Build` | Which model should do the building (writing code, running commands and tests)? | Sonnet (recommended) · Opus · Haiku |
| `Quick Qs` | Which model should answer quick questions? | Haiku (recommended) · Sonnet |
| `Mode` | How should routing work? | Auto (recommended): hand each task to a helper on the chosen model · Suggest only: stay in this session and suggest `/model` switches · Off |

Without the picker, ask the same four questions as a short numbered list. If the user skips or says "default", use the recommended answers.

## 3. Save

```bash
python3 VAULT models set research=<opus|sonnet|fable> execute=<sonnet|opus|haiku> quick=<haiku|sonnet> mode=<auto|suggest|off>
```

Use lowercase model names. If the user typed their own answer, map it to the nearest valid value.

## 4. Confirm in four short lines

```
Gatekeeper is on for this project.
Guard: credentials in your messages are blocked and replaced with placeholders like {{SERVER_IP}} (mode: <guard mode>).
Models: research <X> · build <Y> · quick <Z> (<mode>). Run /gatekeeper again to change.
```

The fourth line depends on the mode:
- **auto:** "From now on I'll hand research, building and quick questions to helpers on those models."
- **suggest:** "I'll suggest a `/model` switch when a big task needs a different model."
- **off:** "Model routing is off."

Get the guard mode from `python3 VAULT mode`. Then stop and wait for the user's next request. From now on, follow the `model-routing` skill for every request, and the `secrets-guard` skill whenever credentials come up.
