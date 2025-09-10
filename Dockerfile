FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.5.16 /uv /uvx /bin/

WORKDIR /app

# Copy all since i don't know the actual dependencies
COPY . .

RUN uv sync

CMD uv run python inference_mqtt.py