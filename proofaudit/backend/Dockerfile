# Контекст сборки — папка Breakthrough/ (рядом лежит ядро core_converter_infr2smt);
# docker compose задаёт его сам: context: .., dockerfile: proofaudit/backend/Dockerfile
ARG PYTHON_IMAGE=python:3.13-slim
FROM ${PYTHON_IMAGE}
RUN pip install --no-cache-dir uv==0.11.32

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PATH="/app/.venv/bin:$PATH" \
    DEMO_DIR=/app/demo/shopdemo FRONTEND_DIR=/app/frontend PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# слой зависимостей: пересобирается, только когда меняются pyproject/uv.lock
COPY proofaudit/backend/pyproject.toml proofaudit/backend/uv.lock* ./
RUN if [ -f uv.lock ]; then uv sync --frozen --no-dev --no-install-project; \
    else uv sync --no-dev --no-install-project; fi

COPY core_converter_infr2smt ./core_converter_infr2smt
COPY proofaudit/backend/app ./app
COPY proofaudit/backend/tests ./tests
COPY proofaudit/demo ./demo
COPY frontend ./frontend
EXPOSE 8000
CMD ["fastapi", "run", "app/main.py", "--port", "8000"]
