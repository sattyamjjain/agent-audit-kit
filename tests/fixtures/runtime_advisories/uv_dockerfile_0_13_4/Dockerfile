FROM python:3.12-slim-trixie
COPY --from=ghcr.io/astral-sh/uv:0.13.4 /uv /uvx /bin/
RUN uv sync --locked
