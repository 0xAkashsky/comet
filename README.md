<div align="center">

<h1>
  <img src="./comet-logo.svg" width="36" height="36" alt="COMET Logo" />
  COMET
</h1>

**COMET (Code Oriented Multi-Layer Exploitation Toolkit)**

Comet reads a repository the way a careful reviewer does, follows every way in to where it can
do damage, and makes a language model prove each finding against code it was actually shown.

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20WSL%20%7C%20macOS-555)
![Models](https://img.shields.io/badge/models-Cursor%20%7C%20OpenAI%20%7C%20Anthropic-8A2BE2)

[Quick start](#-quick-start) ·
[How it works](#-how-it-works) ·
[Providers](#-model-providers) ·
[Command line](#-command-line) ·
[Docs](#-documentation)

</div>

---

## Why Comet

Pasting a repository into a model and asking "is this secure?" fails in four predictable ways.
Comet is built around fixing each one.

| Problem | What usually happens | What Comet does |
|---|---|---|
| **Coverage** | The model reads what fits and silently skips the rest. | Every file gets a verdict, every entrypoint a boundary or a reasoned dismissal, and every sink a reaching flow. Gaps stay visible. |
| **Hallucination** | A convincing exploit story cites code that was never shown. | Findings may cite only source the host supplied. Citations are checked; unsupported claims are saved as gaps, not findings. |
| **Cost** | Every question re-sends a giant prompt. | Route-first mapping, depth that follows impact, batching, cache-friendly prompts and per-stage budgets. |
| **Fragility** | A crash or rate limit throws away hours of paid work. | Every request is journaled before it is sent. Scans pause, resume and replay saved answers without paying again. |

## ✨ Highlights

- **Maps before it hunts.** A model-led survey, triage, entrypoint tracing, sink sweep and
  coverage audit, with Python keeping the books.
- **Goes deep only where it matters.** Clearly defended leads close early; high-impact,
  reachable ones get 18 attack lenses and up to 100 targeted checks.
- **Proves its findings.** Each candidate needs a cited, hop-by-hop path from entrypoint to the
  vulnerable line, then survives an independent reviewer that tries to disprove it.
- **Chains weaknesses.** Lower-impact leads are composed into higher-impact attack paths.
- **Never touches your code.** Comet reads a pinned snapshot. It does not run the target or
  edit it; optional regression tests run only in an offline, read-only Docker sandbox.
- **Works with your models.** Cursor, OpenAI, Anthropic, or any OpenAI- or Anthropic-compatible
  endpoint such as OpenRouter, LiteLLM, vLLM or Ollama.
- **Readable results.** Markdown report, SARIF for code-scanning tools, and JSON coverage,
  triage and cost records. The report is built by code, with no final model call.

## ✨ Bemchmarks

<h1>
  <img src="./benchmark-comet.png" width="736" height="736" alt="COMET Logo" />
</h1>

## 🚀 Quick start

You need an API key for one model provider. The installer detects your OS, installs Python 3.11+
when it is missing, creates `.venv`, installs Comet with its Cursor SDK, and creates
`~/.config/comet2/credentials.env` (owner-only, never overwriting an existing file). It is safe
to rerun.

**1. Install**

Linux, macOS or WSL:

```bash
git clone https://github.com/0xAkashsky/comet.git
cd comet
./install.sh
```

Windows (PowerShell — installs inside WSL):

```powershell
wsl --install -d Ubuntu              # only if WSL is not set up yet; reboot afterwards
git clone https://github.com/0xAkashsky/comet.git
cd comet
.\install.ps1                        # or: .\install.ps1 -Distribution <name>
```

The installer prints the exact next steps when it finishes: the credentials file path, the
command to edit it, and how to launch the console. If Python 3.11+ is missing, Linux/WSL uses
the system package manager (sudo may be requested) and macOS uses Homebrew; install Python from
python.org first if neither is available.

**2. Add an API key**

Edit the credentials file printed by the installer (default
`~/.config/comet2/credentials.env`), uncomment one provider line, and paste your key:

```bash
nano ~/.config/comet2/credentials.env   # or your preferred editor
```

On Windows, open the `\\wsl.localhost\...` path or run the `wsl -d <distro> nano ...` command
printed by `install.ps1`.

```ini
CURSOR_API_KEY=your-key-here        # default provider; uses composer-2.5
# OPENAI_API_KEY=...
# ANTHROPIC_API_KEY=...
```

Check the installation without running a model:

```bash
.venv/bin/python -m comet doctor
```

**3. Start the console**

```bash
./launch.sh                          # Linux, macOS, or inside WSL
```

```powershell
.\launch-wsl.ps1                     # from Windows PowerShell (-Distribution <name> if not Ubuntu)
```

Open **http://localhost:8770**, enter the path of a repository you own, pick a provider and
model, and press **Start security research**. Progress, findings and the code behind them
update live. You can pause, close the browser and resume later.

<details>
<summary>Manual install (without the installer scripts)</summary>

Requires Python 3.11+.

```bash
git clone https://github.com/0xAkashsky/comet.git
cd comet
python3 -m venv .venv
.venv/bin/python -m pip install .
mkdir -p ~/.config/comet2 && chmod 700 ~/.config/comet2
if [ ! -f ~/.config/comet2/credentials.env ]; then
  install -m 600 .env.example ~/.config/comet2/credentials.env
fi
```

`pip install .` pulls `cursor-sdk`, which bundles its own Node.js runtime; no separate Node
install is needed.
</details>

> [!TIP]
> Want to see it work before pointing it at real code? Scan one of the small fixtures in
> [`examples/`](examples), for example `examples/tenant_fixture`, with a low **Model run limit**
> under **Adjustments**.

## 🧭 How it works

```mermaid
flowchart LR
    A[Inventory<br/><sub>pinned snapshot</sub>] --> B[Map<br/><sub>survey · trace · sweep</sub>]
    B --> C[Screen<br/><sub>close the clear</sub>]
    C --> D[Investigate<br/><sub>three attack paths</sub>]
    D --> E[Deep research<br/><sub>18 lenses · 100 checks</sub>]
    E --> F[Prove<br/><sub>cited exploit path</sub>]
    F --> G[Review<br/><sub>observer · classifier</sub>]
    G --> H[Chain]
    H --> I[Report<br/><sub>Markdown · SARIF · JSON</sub>]
```

The model supplies judgment. A Python **harness** supplies everything else: scheduling, memory,
validation, recovery, cost control and the rules for what counts as a finding. Every model answer
is checked against the source before it is saved, and nothing downstream starts until its
prerequisites are complete.

Each scan is stored with the repository under `.comet/scans/<id>/`: the database, every exact
request and answer, evidence, reports and checkpoints. Your project's own files and `.gitignore`
are never modified.

## 🔌 Model providers

Keys live only in `~/.config/comet2/credentials.env` or in environment variables; the web console
never asks for them. Providers without settings appear greyed out with a hint.

| Provider | Settings | Notes |
|---|---|---|
| **Cursor** | `CURSOR_API_KEY` | The reference setup. Fully tested with `composer-2.5`. |
| **OpenAI** | `OPENAI_API_KEY` | Chat Completions with tool calling. |
| **Anthropic** | `ANTHROPIC_API_KEY` | Messages API with tool use, adaptive thinking and prompt caching. |
| **OpenAI-compatible** | `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY` | OpenRouter, LiteLLM, vLLM, Ollama and others. |
| **Anthropic-compatible** | `ANTHROPIC_COMPATIBLE_BASE_URL`, `ANTHROPIC_COMPATIBLE_API_KEY` | Gateways that speak the Messages API. |

Example for OpenRouter:

```bash
OPENAI_COMPATIBLE_BASE_URL=https://openrouter.ai/api/v1
OPENAI_COMPATIBLE_API_KEY=sk-or-v1-...
```

To let dollar budgets stop a non-Cursor scan, add the model's price to
`~/.config/comet2/prices.json`. Full settings and the exact wire formats are in
[docs/providers.md](docs/providers.md).

> [!NOTE]
> OpenAI, Anthropic and compatible providers are new and tested against offline fake servers.
> Cursor with `composer-2.5` is the most thoroughly exercised path.

## 💻 Command line

Everything the console does is also available from the terminal:

```bash
comet web     --port 8770                                    # start the console
comet doctor  --provider openai                              # check a provider; runs no model
comet scan    --repo ~/code/my-app --max-calls 200           # run a scan
comet scan    --repo ~/code/my-app --provider anthropic --model <model-id>
comet resume  --session <id>                                 # continue a paused scan
comet recover --session <id> --dry-run                       # inspect saved answers, no model call
comet prompts --output-dir prompts/                          # write every stage prompt, no model call
comet check-rules --repo examples/beat_totals --rules examples/beat_totals/rules.json
```

Use `.venv/bin/python -m comet ...` if the `comet` command is not on your `PATH`. Useful scan
options include `--map-only`, `--map-scope all` (also map client-only UI code),
`--depth exhaustive`, `--stage-budget` and `--test-image` for sandboxed regression tests.

## 🖥️ Platforms

| Platform | Install | Status |
|---|---|---|
| Linux (x86-64, ARM64) | `./install.sh` | ✅ Supported |
| Windows through WSL | `.\install.ps1` (or `./install.sh` in WSL) | ✅ Supported (`launch-wsl.ps1`) |
| macOS (Intel, Apple Silicon) | `./install.sh` | 🟡 Expected to work; not yet tested |
| Windows without WSL | — | 🟡 Not yet tested |

The Cursor SDK ships its own Node.js runtime (about 180 MB), so Node is not required.
Docker is needed only for the optional sandboxed regression tests.

## 🛡️ Responsible use

Comet is for reviewing code **you own or are authorized to assess**. It performs research
on a local copy: it never sends traffic to a live system, and its prompts state that the target
is your own pinned repository. Treat its findings as leads for a human reviewer, not as a
guarantee that code is safe.

## 📚 Documentation

| Read | For |
|---|---|
| [`comet2-guide/`](comet2-guide/index.html) | **How Comet works**: an illustrated tour of every stage, with a worked example |
| [`comet2-atlas/`](comet2-atlas/index.html) | Interactive map of the whole system |
| [docs/providers.md](docs/providers.md) | Provider settings, pricing and wire formats |
| [docs/WORKFLOW.md](docs/WORKFLOW.md) | The research workflow stage by stage |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | State, recovery, investigation and validation |
| [docs/TECHNICAL_NOTES.md](docs/TECHNICAL_NOTES.md) | Detailed behaviour, limits and release history |
| [skills/](skills) | The 14 method documents every stage prompt is built from |

The guide and atlas are static pages: open their `index.html` in a browser.

## 🧪 Development

```bash
COMET_TEST_ONLY_COMPOSER=1 .venv/bin/python -m unittest discover -s tests -v
```

`COMET_TEST_ONLY_COMPOSER=1` allows only `composer-2.5`, so nothing expensive can run while
testing; the suite itself is fully offline. `./launch.sh --test-mode` and
`.\launch-wsl.ps1 -TestMode` start the console the same way. Do not use test mode for real
scans: it blocks every other model.

## 📄 License

[Apache License 2.0](LICENSE). Copyright 2026 Comet contributors.
