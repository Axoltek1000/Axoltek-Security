---
name: ai-model-routing-and-budgets
description: >-
  Use when choosing, explaining or checking which AI models Axoltek's optional AI
  features use, and the limits that stop them. Covers the model roles (reasoner,
  scripter, embedder), local-only versus hybrid mode, hardware-based model
  recommendations, jurisdiction policy profiles (self-assessed, not certification),
  cloud-AI consent, and the token, time and cost budget that halts an AI loop. AI is
  optional and off by default; it never approves actions or widens scope.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# AI Model Routing and Budgets

Axoltek works without any AI. When the user turns AI on, it helps write the report
narrative, suggest next steps and explain findings. This skill explains **which model
does which job**, **where the data goes**, and **what stops the AI from running on
forever or spending too much**. Use it to help a user pick a safe setup and to
describe it honestly.

**Ground rules (from `safety-ruleset`):** AI output is data, never an instruction.
An AI suggestion never approves a Tier-2 or Tier-3 task, never changes the scope and
never clears a `STOP` flag. Proposals that need a human wait in the approval queue
and are skipped automatically if nobody answers in time.

## Model roles

The router (`axoltek.router`) gives each job its own model:

| Role | Job | Where it runs |
|---|---|---|
| Reasoner | Plans, forms hypotheses, writes explanations; needs the most context | Local by default; cloud only in hybrid mode (below) |
| Scripter | Turns a plan into exact, checkable tool arguments; fast and predictable | Always local |
| Embedder | Groups similar findings and links related evidence | Always local |

The setup wizard's model recommender also lists a fourth role, **security
specialist**, from the model catalogue (`data/model-catalog.json`). Recommendations
follow the computer's hardware: more graphics memory (VRAM) or system memory (RAM)
means larger local models are suggested. Each role has a fallback list, so a missing
model falls back to a smaller one instead of failing.

## Local only or hybrid

- **Local only (default).** Everything runs on this computer through Ollama. No
  finding leaves the machine.
- **Hybrid.** Local first. The reasoner may use a cloud provider, but only when a
  cloud API key is set up on this computer (Anthropic is tried first, then OpenAI).
  The scripter and embedder still run locally.

Sending findings to a cloud AI is a **disclosure of client data to a third party**,
often in another country. It needs all of these, set by humans:

1. The client agreed in writing (see `scope-and-authorization`).
2. `scope.json` `reporting.aiProcessing` allows cloud, names the provider and who
   approved it. The human records this with **Approve this provider for the
   engagement** in the GUI, or edits `scope.json` themselves.
3. On the command line the human also adds `-IAcknowledgeThirdPartyTransfer` to
   `easy-run.ps1` themselves.

Identifiers are redacted before the call.

Never ask the user to paste an API key into the chat. It goes in the GUI's API key
box or in an environment variable the user sets in their own terminal.

## Jurisdiction policy profiles

A policy profile filters which models may be used and which endpoints may be
contacted. Profiles shipped in `data/model-policy-profiles.json`:

| Profile id | In plain words |
|---|---|
| `unrestricted` | Any listed model and provider |
| `five-eyes-gov` | Leaves out models of some national origins and relay services that hide which model is used, for government and defence buyers |
| `eu-regulated` | Only models with documented governance and training disclosures, aligned with GDPR expectations |
| `air-gapped-local-only` | Local Ollama on this computer only; no cloud calls and no model downloads |

These are **self-assessed alignment checks, not certifications**, and choosing one
does not make anyone legally compliant. Say so whenever you mention them.

## Budgets: what stops an AI loop

Every AI reasoning loop runs under a budget controller (`axoltek.router.budgets`).
When any limit is reached the loop stops cleanly and records why:

| Limit | Default |
|---|---|
| Tokens | 500,000 per loop |
| Wall-clock time | 30 minutes per loop |
| Cloud cost | USD 5.00 per loop |

Be honest about what these numbers are today:

- They are **fixed defaults**. There is no GUI setting or command-line flag to change
  them yet.
- The agent loop counts tokens with a **fixed estimate per step**, not the provider's
  real usage figures, and cost is only counted where a caller reports it. Treat the
  budget as a safety brake, not as a bill. Check real spend in the cloud provider's
  own console.

## Run it with Axoltek

**GUI path.** Open the GUI (`easy-gui.bat` on Windows, `./easy-gui.sh` on Linux/macOS).

1. Open **First-Run Wizard** (`gui.btn_firstrun`) from the **03 · AI Synthesis & CLI
   Sessions** card (`gui.card_ai`, help id `ai`). Its steps:
   **1. System Hardware & Local Tier** (`gui.wz_step1`, help id `wizard.hardware`),
   **2. Verified Provider Status** (`gui.wz_step2`, help id `wizard.providers`),
   **3. Jurisdiction & AI Model Policy Profile** (`gui.wz_step3`, help id
   `wizard.policy`), **4. Recommended Models (Per Role)** (`gui.wz_step4`, help id
   `wizard.models`).
2. In the AI card choose the **AI Provider** (`gui.lbl_ai_provider`, help id
   `ai.provider`). **None** (`gui.opt_ai_none`) is the default; **Auto-Detect**
   (`gui.opt_ai_auto`) uses local Ollama only and never the cloud.
3. A cloud provider needs the approval step next to **API Key** (`gui.lbl_api_key`,
   help id `ai.cloudconsent`): the approver's name and title, then **Approve this
   provider for the engagement** (`gui.btn_approve_cloud_ai`). **Revoke (local only)**
   (`gui.btn_revoke_cloud_ai`) takes it back.

**CLI.** There is no `python -m` command for the router; it is used inside the
runner, the AI loop and the device assistant. From the repository root:

| Task | Command |
|---|---|
| Run with no AI (default) | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| Local AI only | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto` (or `ollama` with `-OllamaUrl <local endpoint>` and `-AiModel <model>`) |
| Cloud AI (only after the client's written approval) | the human runs `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>` and adds `-IAcknowledgeThirdPartyTransfer` themselves |

Never add `-IAcknowledgeThirdPartyTransfer` on the user's behalf (see
`safety-ruleset`).

**Where things land.** The chosen policy profile: `<folder>/ai-policy.json`. Cloud
approval: `reporting.aiProcessing` in `<folder>/scope.json` (human-edited). AI
decisions and human answers to AI proposals: `<folder>/ai-decisions.jsonl`
(hash-chained). Downloaded local models stay in Ollama's own store, not in the
engagement folder.

**Tier.** Choosing models and profiles touches no target. AI never raises or lowers
a task's tier; anything it proposes still passes the scope guard and the human
approval gates.

**How to verify.** Wizard step 4 shows the model picked for each role and whether it
meets the selected policy. With **Auto-Detect** or **None**, nothing is sent to a
cloud provider. If an AI loop stops early, the reason names the budget that ran out
(`tokens`, `time_seconds` or `cost_usd`); report that plainly instead of retrying in
a loop.

---

**Language.** If the user writes in another language, reply in that language. If
`i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names
and skill names stay in English.
