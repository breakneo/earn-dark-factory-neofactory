# NeoFactory — Dark Factory Hackathon Submission (`exposure`)

- **Team**: **NeoFactory** (Solo entry by Rick Ren · `@breakneo` · `hi@breakneo.cv`)
- **Track**: **Exposure** (All 4 sequential stages completed: `stage-1/`, `stage-2/`, `stage-3/`, `stage-4/`)
- **Factory Architecture**: 4-seat autonomous Band Desktop factory (`@agy-architect`, `@agy-builder`, `@agy-critic`, `@agy-optimizer`) running on native **Google Antigravity ACP (`gemini-4-neon`)**
- **Run Integrity**: 100% autonomous from a single initial room dispatch (`Exposure Official Run 04`, room `f3f53597-fcd9-467e-a2c9-66510505f699`), **zero human steering**, **1h 56m 44s** end-to-end wall-clock delivery (`2026-12-16T19:35:06Z` → `2026-12-16T21:31:50Z`), **16 un-squashed multi-seat commits** (`4874962` → `e621fbe`), **zero manual edits** to `stage-1/`..`stage-4/`.
- **License**: MIT (`LICENSE`)

---

## Verification Snapshot (Fresh Clone · `--mode isolated`)

| Stage | Frozen Commit | Official Isolated Suite | Claimed / Share / Overshoot | Optimizer `world_N` Quarter Score (vs. Baseline) | Max Module Size |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 1** | `5100e31` | `8/8 PASS` (`0` leaks / fabrications) | `claimed: 1` · `share: 1.0` · `null` | `52.12` avg (`55.5` largest) · `/plans` p95 `34.83 ms` | `654` lines (`12` modules) |
| **Stage 2** | `3010a14` | `20/20 PASS` (S1 `8/8` + S2 `12/12`) | `claimed: 2` · `share: 1.0` · `null` | `58.10` default avg (`76.7` largest) · `/plans` p95 `38.00 ms` | `737` lines (`16` modules) |
| **Stage 3** | `2cfe20f` | `26/26 PASS` (S1–S3 + S2→S3 upgrade) | `claimed: 3` · `share: 1.0` · `null` | `74.09` all-profile avg (`79.0` largest `shared`) · `/plans` p95 `120.34 ms` | `817` lines (`19` modules) |
| **Stage 4** | `e621fbe` | `32/32 PASS` (S1–S4 + S1→2→3→4 upgrades) | `claimed: 4` · `share: 1.0` · `null` | `76.29` all-profile avg (`80.1` largest `interrupted`) · `/plans` p95 `93.36 ms` (max `182.75 ms`) | **`667` lines (`21` modules)** |

---

## Repository Map

```text
.
├── README.md        # This overview & quickstart
├── FACTORY.md       # Complete factory architecture, setup guide, iterative lessons & cost/time disclosure
├── LICENSE          # MIT License
├── mandates/        # 4 generic, zero-task-vocabulary Band seat mandates
│   ├── agy-architect.md
│   ├── agy-builder.md
│   ├── agy-critic.md
│   └── agy-optimizer.md
├── room.json        # Unmodified full Band room transcript (Exposure Official Run 04)
├── usage.json       # Harness usage scan (Antigravity ACP usage disclosed in FACTORY.md)
├── stage-1/         # Self-contained Stage 1 container service (frozen at 5100e31)
├── stage-2/         # Self-contained Stage 2 service + offline executive dashboard (frozen at 3010a14)
├── stage-3/         # Self-contained Stage 3 service + dependency/as_of dashboard (frozen at 2cfe20f)
└── stage-4/         # Self-contained Stage 4 bi-temporal service + full dashboard (frozen at e621fbe)
```

---

## How to Run & Verify

### 1. Run Any Stage Standalone in Docker (Offline Runtime)
```sh
docker build -t exposure-stage-4 ./stage-4
# Strict zero-network offline container smoke check:
docker run --rm --cpus=2 --memory=3g --network=none -e PORT=8080 exposure-stage-4
# Or with local host port mapping to browse the Stage 2–4 Operations Dashboard:
docker run --rm -p 8410:8080 --cpus=2 --memory=3g -e PORT=8080 exposure-stage-4
# Open http://127.0.0.1:8410/dashboard
```
See each stage's `RUN.md` for environment variables, data persistence paths, and exact startup instructions.

### 2. Verify Against the Official Buildathon Harness
From a clean clone of `band-ai/starfield-buildathon-2026`:
```sh
python -m harness check /path/to/this-repo --track exposure
python -m harness run --track exposure --repo /path/to/this-repo --all --mode isolated
```

---

## Highlights Worth Inspecting

1. **Modular, Human-Maintainable Codebase (`stage-4/app/`)**: Every single one of the 21 Python production modules in Stage 4 is `<= 667` lines — cleanly separated into `models.py`, `versions.py`, `deps.py`, `validation.py`, `storage.py`, `timeline.py`, `state.py`, `service.py`, `service_advisories.py`, `queries.py`, `routes.py`, `dashboard.py`, `export_import.py`, `import_legacy.py`, and four focused planner modules (`planner.py`, `planner_bundles.py`, `planner_dual.py`, `planner_reliability.py`).
2. **Executive Container-Local Operations Dashboard (`stage-2/` → `stage-4/`)**: Zero external CDNs or fonts; polished sign-in framing, 5 semantic KPI cards, two inline SVG breakdown charts (`State breakdown` and `Ecosystem mix`), responsive 2-column `390px` mobile grid with `0px` horizontal overflow, transparent large-fleet scope banner, ecosystem/state/search filters, Stage 3 `Via` dependency pills & `As of day` time travel, and Stage 4 `Accepted until` badges & `Known day` bi-temporal replay.
3. **General-Purpose Algorithmic Planner Progression**: Deterministic Unified Lagrangian Dual planner evolving across stages without seed memorization — rolling-horizon shadow pricing (Stage 1) → shared-slot UFL & freeze avoidance (Stage 2) → coordinated dependency bundles (Stage 3) → accepted-risk masking, online Team Availability HMM with zero-slot shared probing, and deployment-correlated Bayesian pending-late-scan posteriors (Stage 4).
