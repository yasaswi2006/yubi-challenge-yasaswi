# Reproducible image: exact base tag, hash-locked test deps, stdlib-only runtime.
FROM python:3.12.7-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src

WORKDIR /app
COPY requirements.lock .
RUN pip install --require-hashes --no-deps -r requirements.lock

COPY pyproject.toml ./
COPY src ./src
COPY tests ./tests

RUN useradd --create-home --uid 10001 auditor && mkdir -p /app/out && chown auditor /app/out
USER auditor

# 1) full test suite (unit + property-based invariants + quality gates)
# 2) end-to-end: generate 3 x 20k labelled calls, audit in parallel, score, benchmark
CMD ["sh", "-c", "python -m pytest -q && python -m vaudit demo --n 20000 --out /app/out"]
