# SOC agent API (T09): receives Wazuh's alerts at http://172.30.1.30:8000/webhook/wazuh.
# Built from the repo root (see lab/docker-compose.yml): the API imports shared/.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SOC_DB_PATH=/data/soc.db \
    SOC_AGENT_CACHE_DIR=/data/agent-cache \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

# Dependencies first, at the exact versions of uv.lock: this layer is cached
# until pyproject.toml or uv.lock change, so code edits rebuild in seconds.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY shared/ shared/
COPY backend/ backend/
COPY agent/ agent/
COPY executor/ executor/
COPY mcp_servers/ mcp_servers/
COPY data/ data/
COPY scripts/check_keys.py scripts/test_llm_tools.py scripts/

# Run as an unprivileged user; /data holds SQLite and the completion cache.
RUN useradd --system --uid 1000 --home-dir /app api \
 && mkdir /data && chown api /data
USER api

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"

CMD ["uvicorn", "backend.app:app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8000"]
