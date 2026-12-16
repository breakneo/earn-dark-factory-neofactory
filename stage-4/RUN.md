# Exposure — Stage 4

HTTP API service and browser Operations Dashboard tracking multi-ecosystem deployments (`plain`, `wren`, `heron`, `crane`), dependency requirements, `via` top-level tracing, advisory amendments and withdrawals, late exploits, late scans, bi-temporal `(as_of, known)` queries, accepted risk, coordinated patch plans, and Stage 1–3 upgrade import.

## Build and Run

From this directory (`stage-4/`):

```sh
docker build -t exposure-stage-4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

To verify health and open the operations dashboard:

```sh
curl -f http://localhost:8080/health
# Browser: http://localhost:8080/dashboard
```

## Runtime Configuration

- `PORT`: HTTP listening port inside the container (default: `8080`).
- `EXPOSURE_DB_PATH`: Persistent SQLite database path inside the container (default: `/data/exposure.db`, WAL mode with `PRAGMA synchronous=FULL`).
- Runtime requires zero outbound network access; the dashboard is 100% self-contained.
