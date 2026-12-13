FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /workspace/node

COPY node/pyproject.toml node/README.md ./
COPY node/src ./src
COPY node/tests ./tests

RUN python -m pip install --no-cache-dir ".[test]"

CMD ["python", "-m", "pytest", "-q", "tests"]
