FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.12.9 /uv /usr/local/bin/uv
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev && groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --no-create-home sentinel \
    && install -d -o sentinel -g sentinel -m 0750 /data
COPY sentinel ./sentinel
USER sentinel
EXPOSE 8000
CMD ["/app/.venv/bin/python", "-m", "uvicorn", "sentinel.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
