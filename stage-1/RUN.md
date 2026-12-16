# Exposure — Stage 1

HTTP API service tracking fleet software deployments, published security advisories, open exposures, and daily patch plans.

## Build and Run

From this directory (`stage-1/`):

```sh
docker build -t exposure-stage-1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
```

To verify the service is healthy:

```sh
curl -f http://localhost:8080/health
```

## Runtime Configuration

- `PORT`: HTTP listening port inside the container (default: `8080`).
- `EXPOSURE_DB_PATH`: Persistent SQLite database path inside the container (default: `/data/exposure.db`, WAL mode with `PRAGMA synchronous=FULL`).
- Runtime requires zero outbound network access.
