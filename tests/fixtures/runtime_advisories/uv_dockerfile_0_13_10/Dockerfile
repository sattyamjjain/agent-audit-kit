FROM python:3.12-slim-trixie
COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /bin/
RUN uv sync --locked
