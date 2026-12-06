# Container build for the Zetru inline MCP security broker (based on Dockerfile.broker).
#
# Build:
#   docker build -f Dockerfile -t zt-broker .
#
# Run (no internet access needed at runtime; CPU-only):
#   docker run --rm -p 8200:8200 \
#     -v "$(pwd)/audit:/audit" \
#     -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
#     -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog \
#     -v "$(pwd)/src/sentinel_sandbox/catalog:/catalog:ro" \
#     zt-broker
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_CACHE_DIR=/tmp/uv-cache \
    UV_HTTP_TIMEOUT=180 \
    UV_CONCURRENT_DOWNLOADS=4

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY src ./src
COPY mybroker ./mybroker
RUN uv sync --frozen --no-dev \
    && rm -rf /tmp/uv-cache /root/.cache

RUN groupadd --gid 1000 broker \
    && useradd --uid 1000 --gid broker --create-home --shell /usr/sbin/nologin broker \
    && mkdir -p /audit \
    && chown -R broker:broker /app /audit \
    && chmod 1777 /audit

VOLUME ["/audit"]
USER broker

ENV BROKER_MODULE=mybroker.policy \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    SENTINEL_AUDIT_PATH=/audit/audit.jsonl

EXPOSE 8200
CMD ["sh", "-c", "exec uv run --offline --no-sync sentinel broker --module \"$BROKER_MODULE\""]
