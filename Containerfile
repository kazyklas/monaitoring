# monaitoring container image. Build: podman build -t monaitoring -f Containerfile .
# Run it with host networking and read-only host mounts: see packaging/container/compose.yaml.

FROM docker.io/library/node:22-bookworm-slim AS dashboard
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npx tsc -b && npx vite build --outDir /dashboard --emptyOutDir

FROM ghcr.io/astral-sh/uv:0.14 AS uv

FROM docker.io/library/python:3.12-slim-bookworm AS build
COPY --from=uv /uv /usr/local/bin/uv
# The environment is built where it runs: its scripts name their Python by full path, so a
# copy to another folder would not start.
ENV UV_PROJECT_ENVIRONMENT=/app UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project --extra anthropic --extra apprise
COPY src/ src/
# src/monaitoring/data/monaitoring.yaml is a link to this file, so that there is one copy.
COPY examples/monaitoring.yaml examples/monaitoring.yaml
COPY --from=dashboard /dashboard src/monaitoring/web
RUN uv sync --frozen --no-dev --no-editable --extra anthropic --extra apprise

FROM docker.io/library/python:3.12-slim-bookworm
# journalctl reads the host's journal from the mounted /var/log and /run/log; git checks out a
# linked NixOS configuration repository (nixos: in the config). Keep the number 9130: the volumes
# of existing installs belong to it, and the documented setup creates it on the host for D-Bus.
# The log of this install is removed: it would be read as a change of the computer.
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd ca-certificates git \
 && rm -rf /var/lib/apt/lists/* /var/log/apt \
 && useradd --system --uid 9130 --home-dir /data --shell /usr/sbin/nologin monaitoring \
 && mkdir -p /data /config && chown monaitoring /data
COPY --from=build /app /app
COPY packaging/container/config.yaml /config/config.yaml
# MONAITORING_IMAGE_CONFIG: the one config path that may be missing (an empty ./config mount).
ENV PATH=/app/bin:$PATH HOME=/data MONAITORING_STATE_DIR=/data \
    MONAITORING_IMAGE_CONFIG=/config/config.yaml
USER monaitoring
VOLUME /data
EXPOSE 9130
LABEL org.opencontainers.image.source="https://github.com/kazyklas/monaitoring" \
      org.opencontainers.image.description="AI monitoring for Linux hosts" \
      org.opencontainers.image.licenses="Apache-2.0"
# Takes server.listen and server.port from the config.
HEALTHCHECK --interval=60s --timeout=10s CMD monaitoring health --config /config/config.yaml
ENTRYPOINT ["monaitoring"]
CMD ["run", "--config", "/config/config.yaml"]
