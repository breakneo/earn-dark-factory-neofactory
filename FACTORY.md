# NeoFactory — Factory Architecture & Engineering Report

NeoFactory is a reusable, 4-seat autonomous software factory built on **Band Desktop (v0.6.3)**. Another team can stand it up from this document and `mandates/` alone and point it at any multi-stage backend, algorithmic planning, or web service specification without editing a single line of any mandate.

---

## 1. Seat Topology & Ownership

NeoFactory separates **orchestration**, **modular implementation**, **algorithmic optimization**, and **independent adversarial + visual verification** into four Band Desktop seats with non-overlapping authority:

| Seat Name | Band Handle | Harness & Model | Git Author Identity | Primary Responsibility | What It Explicitly Refuses |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Agy Architect** | `@agy-architect` | Google Antigravity ACP · `gemini-4-neon` | `Agy Architect` | Sequential stage decomposition, strict stage freezing, self-contained handoffs, resource serialization, and final reporting | Writing production code; reading future stage specs early; editing frozen stages; asking humans for steering |
| **Agy Builder** | `@agy-builder` | Google Antigravity ACP · `gemini-4-neon` | `Agy Builder` | Modular containerized service (`<700` lines/file target), crash-safe persistence, strict validation, executive offline UI, `Dockerfile`, `RUN.md`, and starting policy | Signing off its own stage; touching frozen prior stages; building monolithic files; writing to sample tests |
| **Agy Optimizer** | `@agy-optimizer` | Google Antigravity ACP · `gemini-4-neon` | `Agy Optimizer` | Principled general-purpose decision policies, latency budgeting, multi-seed simulation benchmarking, and transparent main-chat benchmark reports | Hardcoding seeds/fixtures; violating spec invariants; exceeding half the per-request latency budget; monolithic planner bloat |
| **Agy Critic** | `@agy-critic` | Google Antigravity ACP · `gemini-4-neon` | `Agy Critic` | Clause-by-clause full-spec auditing, modularity gate (`>900` lines reject), muted headless Playwright desktop (`1440px`) + mobile (`390px`) visual inspection, and official `--mode isolated` gatekeeping | Editing production code directly; accepting self-reported checks; passing barebones UIs or monoliths; skipping isolated offline runs |

### Why 4 Seats Instead of 3?

A classic 3-seat band (`Planner + Implementer + Reviewer`) forces one implementer to trade off rock-solid spec compliance, clean modularity, and responsive UI craft against deep quantitative optimization. Splitting **Builder** and **Optimizer** behind clean module boundaries (`planner.py` + helper modules) unlocked:

1. **True intra-stage parallelism**: While Builder implemented storage, validation, HTTP routes, upgrade imports, and the offline dashboard, Optimizer prototyped and ablated general decision policies in parallel, and Critic drafted clause-by-clause adversarial suites in parallel.
2. **Real multi-seat Git authorship**: Across the **16 un-squashed commits** in this submission (`4874962` → `e621fbe`), `Agy Builder` authored **12** structured service/UI/container commits (3 per stage) and `Agy Optimizer` authored **4** dedicated algorithmic commits (1 per stage), each independently audited by `Agy Critic`.
3. **Serialized heavy Docker checks**: Architect and Critic strictly serialized Docker builds and `--mode isolated` runs so CPU/memory limits (`2 vCPU / 3 GiB`) never contended or produced noisy latency measurements.

---

## 2. How to Stand Up NeoFactory on Any Project

### Prerequisites
- Band Desktop v0.6.3+ (`band` CLI on `PATH`, signed in via `band init`, `band doctor` green)
- Google Antigravity CLI (`agy` on `PATH`, authenticated) — or substitute any Band-supported provider (`--transport opencode`, `--transport codex-app-server`, etc.)
- Docker Desktop + Git + Python 3.12+ (with Playwright Chromium installed for Critic's muted UI inspections)

### Step-by-Step Setup

```sh
WORKDIR="/absolute/path/to/band-work"
MANDATES="/absolute/path/to/this-repo/mandates"
AGY="$(which agy)"

# 1. Initialize a clean, empty result repo (do NOT set repo-local user.name)
mkdir -p "$WORKDIR/result" "$WORKDIR/checks"
git -C "$WORKDIR/result" init -b main

# 2. Provision the 4 persistent Band Desktop seats
for spec in \
  "Agy Architect|agy-architect|Factory lead coordinator and specification analyst|Agy Architect|agy-architect@neofactory.local" \
  "Agy Builder|agy-builder|Core service, UI, and container implementer|Agy Builder|agy-builder@neofactory.local" \
  "Agy Critic|agy-critic|Independent specification auditor and offline container gatekeeper|Agy Critic|agy-critic@neofactory.local" \
  "Agy Optimizer|agy-optimizer|Algorithmic planner, latency auditor, and simulation verifier|Agy Optimizer|agy-optimizer@neofactory.local"; do
  IFS='|' read -r name handle desc author email <<< "$spec"
  band agent create \
    --session "$handle" \
    --name "$name" \
    --handle "$handle" \
    --description "$desc" \
    --cwd "$WORKDIR" \
    --transport acp \
    --acp-registry-id antigravity-acp \
    --spawn-command "$AGY" \
    --spawn-arg acp \
    --runtime-model gemini-4-neon \
    --git-author-name "$author" \
    --git-author-email "$email"
done

# 3. Create a fresh room with all 4 seats + operator and dispatch once
ROOM=$(band chat new --as <you>/agy-architect \
  --with <you>/agy-builder \
  --with <you>/agy-critic \
  --with <you>/agy-optimizer)
band chat add --as <you>/agy-architect "$ROOM" <you>
band room rename "$ROOM" "Factory Run"
```

Because Band's ACP transport does not accept `--instructions-file` directly on agent creation, the single initial dispatch tells `@agy-architect` to read `mandates/agy-architect.md` and pass each peer its exact mandate file path (`mandates/agy-builder.md`, `mandates/agy-critic.md`, `mandates/agy-optimizer.md`) on its first handoff. All four mandates are 100% generic and pass `harness check` with **0 track-specific vocabulary hits**.

---

## 3. Factory Evolution: Real Failures Caught & Fixed Across Runs

Rather than hand-patching generated output, every engineering lesson we discovered during rehearsal and earlier runs was fed back strictly into **generic factory rules in `mandates/`**, followed by a brand-new empty repository and fresh Band room:

1. **Toy Track Rehearsal (`Toy Rehearsal 01`, 56 min, 4/4 gates green)**:
   - *Live race-condition catch*: Under rapid 50-click headless Playwright bursts on the Stage 2 browser UI, Optimizer caught an overlapping fetch race condition and shipped a serialization fix before Critic's isolated sign-off.
   - *Git authorship hygiene*: Discovered that repo-local `git config user.name` masked individual seat authorship; fixed by removing repo-local overrides and specifying explicit per-seat commit identity (`Agy Builder` vs. `Agy Optimizer`).
2. **Provider Quota Recovery (`Run 01` → `Run 02`)**:
   - *What failed*: `Run 01` (`OpenCode` via third-party Google AI Ultra allowance) finished Stage 1 cleanly in 68 min (Go + CRC32 WAL + MCF, `-57%` to `-64%` loss), then hit `402 provider.quota` entering Stage 2.
   - *Clean recovery*: Rather than mixing harnesses mid-room, we migrated cleanly to native **Google Antigravity ACP (`gemini-4-neon`)** and started fresh in `Run 02`.
3. **Ruthless Post-Run-02 Audit → Generic Mandate v2 Upgrade (`Run 02` → `Run 03` / `Run 04`)**:
   - `Run 02` passed all 4 stages in `--mode isolated` in `2h 19m 50s`, but a strict customer + code-maintainability audit revealed three real weaknesses:
     - **Monolithic file bloat**: `stage-4/app/store.py` had grown to **3,577 lines** and `planner.py` to **1,861 lines**.
     - **Barebones UI & mobile stacking**: The Stage 2 dashboard was a raw unstyled table, stacked tall full-width cards on `390px` mobile viewports, gave no scope indicator when capping large fleets at 50 rows, and never evolved visually in Stages 3–4.
     - **Opaque collaboration trail**: Optimizer posted mostly via background tasks instead of concise main-chat benchmark reports.
   - *Generic mandate upgrade (`0` track vocabulary hits)*: We updated `agy-builder.md`, `agy-critic.md`, `agy-optimizer.md`, and `agy-architect.md` with:
     - A generic `<700`-line modularity target (and `>900`-line Critic rejection gate);
     - Executive offline UI principles (polished sign-in framing, compact 2-column `390px` mobile KPI grid, container-local inline SVG visual summaries, operator filters/search, scope notices, and clean UI evolution when later stages add new states);
     - Mandatory muted Playwright visual inspection across Desktop (`1440×900`) and Mobile (`390×844`) by Critic;
     - Concise, auditable main-chat handoffs and benchmark reports from every seat.
4. **Overnight Network Drop Integrity (`Run 03` → `Run 04`)**:
   - `Run 03` immediately validated the upgraded mandates (max Python module dropped from 3,577 → 707 lines, and Critic actively rejected a Stage 2 mobile flexbox flaw forcing a dedicated fix commit), but an external 5-minute host network EOF during Stage 4 optimization left `agy-optimizer` dormant mid-turn.
   - Strictly obeying the zero-human-steering rule, we never sent a recovery nudge into `Run 03`'s room. Instead, we archived `Run 03` and launched **`Exposure Official Run 04`** (`f3f53597-fcd9-467e-a2c9-66510505f699`) from a brand-new empty repository and fresh room — which completed all 4 stages cleanly in **`1h 56m 44s`**!

### Concrete Improvements Measured in Run 04 (vs. Run 02)

| Dimension | Run 02 (Baseline Factory) | Run 04 (Submitted Factory) | Improvement |
| :--- | :--- | :--- | :--- |
| **End-to-End Delivery Time** | `2h 19m 50s` | **`1h 56m 44s`** | **-23m 06s faster** (tie-breaker advantage) |
| **Largest Stage 4 Python File** | `3,577` lines (`store.py`) | **`667` lines** (`planner.py`, 21 modules) | **-81.4% bloat reduction** (every file `<670` lines) |
| **Stage 4 Dashboard UX** | Raw table, blank auth screen, mobile card stack, no S3/S4 UI evolution | Branded auth card, 5 KPI cards, 2 inline SVG charts, 2-col 390px mobile grid (`0px` overflow), `Via` pills, live `As of` + `Known day` bi-temporal controls & `Accepted until` badges | **Executive presentation-ready** (verified visually at 1440px & 390px) |
| **Main-Chat Visibility** | Optimizer relied mostly on background task logs | Explicit Optimizer benchmark reports & Critic UI/modularity/adversarial sign-offs in main room chat | Full end-to-end auditability in `room.json` |

---

## 4. Measured Time, Model Usage & Cost Disclosure

Because all four seats ran on **Google Antigravity ACP (`agy acp` v1.5.30)** rather than Claude Code or Codex, `python -m harness usage` reports `0` local Claude/Codex sessions in `usage.json`. Per the Participant Guide's disclosure requirement for non-Claude/Codex harnesses, full measured delivery time, hardware, and cost details are reported below:

- **Host Hardware**: Local Apple Silicon Mac (Apple M4, 24 GB unified memory, macOS), Docker Desktop (`2 vCPU / 3 GiB` enforced during `--mode isolated` runs).
- **Harness & Model**: Google Antigravity ACP (`agy` v1.5.30), model `gemini-4-neon`, effort `high` across all 4 seats.
- **Billing & Direct Spend**: Covered under an existing **Google AI Ultra** subscription (`$0` incremental pay-per-token API spend for Run 04).
- **Total Wall-Clock Delivery Time (`Exposure Official Run 04`, room `f3f53597-fcd9-467e-a2c9-66510505f699`)**:
  - **Initial Dispatch**: `2026-12-16T19:35:06Z` (`2026-12-17 03:35:06 +08:00`)
  - **Final 4-Stage Sign-Off**: `2026-12-16T21:31:50Z` (`2026-12-17 05:31:50 +08:00`)
  - **Total Elapsed**: **1 hour 56 minutes 44 seconds** (zero human messages after dispatch).

| Stage | Frozen Commit | Completed (UTC) | Cumulative Elapsed | Isolated Suite (`--mode isolated`) | Optimizer `world_N` Quarter Score & Latency | Critic Independent Audit |
| :--- | :--- | :--- | ---: | :--- | :--- | :--- |
| **Stage 1** | `5100e31` | `20:03:19Z` | `28m 13s` | `8/8 PASS` (`claimed: 1`, `share: 1.0`, `overshoot: null`) | `52.12` avg (`55.5` largest), `8/8` audit PASS, `/plans` p95 `34.83 ms` | `11/11` adversarial, 50-concurrency & `SIGKILL` checks PASS |
| **Stage 2** | `3010a14` | `20:24:25Z` | `49m 19s` | `20/20 PASS` (`claimed: 2`, `share: 1.0`, `overshoot: null`) | `58.10` default avg (`76.7` largest), `8/8` audit PASS, `/plans` p95 `38.00 ms` | `6/6` adversarial + S1→S2 upgrade + muted Playwright desktop/mobile UI PASS |
| **Stage 3** | `2cfe20f` | `20:45:41Z` | `1h 10m 35s` | `26/26 PASS` (`claimed: 3`, `share: 1.0`, `overshoot: null`) | `74.09` all-profile avg (`79.0` largest `shared`), `7/7` audit PASS, `/plans` p95 `120.34 ms` | `6/6` adversarial deps/`as_of`/S2→S3 upgrade + muted Playwright UI PASS |
| **Stage 4** | `e621fbe` | `21:31:50Z` | **`1h 56m 44s`** | `32/32 PASS` (`claimed: 4`, `share: 1.0`, `overshoot: null`, automated S1→2→3→4 upgrades) | `76.29` all-profile avg (`80.1` largest `interrupted`), `9/9` audit PASS, `/plans` p95 `93.36 ms` (max `182.75 ms`) | `9/9` adversarial bi-temporal/amendment/withdrawal/late-scan/acceptance/`SIGKILL` + unseen `world_4` spot-check + muted Playwright UI + `<670`-line modularity PASS |

- **Room Activity Breakdown (`room.json`, `2,220` total events, `38` chat text messages, `0` credential hits)**:
  - `Rick Ren` (Human Operator): `1` message (single initial dispatch at `19:35:05Z`, zero follow-up steering)
  - `Agy Architect`: `17` messages (stage dispatches, parallel coordination, freeze records, final summary)
  - `Agy Critic`: `8` messages (independent adversarial, modularity, visual Playwright & isolated sign-offs)
  - `Agy Optimizer`: `8` messages (algorithmic handoffs & live Docker `world_1..4` benchmark reports)
  - `Agy Builder`: `4` messages (stage implementation handoffs across 12 un-squashed commits)

---

## 5. Contact

- **Author / Team Lead**: Rick Ren (`NeoFactory`)
- **Email**: `hi@breakneo.cv`
