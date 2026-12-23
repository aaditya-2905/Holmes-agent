# Holmes fleet control plane. Build context is the repo root:
#   docker build -f local-sre/fleet.Dockerfile .
# Normally used through ./fleet (docker-compose.fleet.yaml), which runs three services from this image:
#   fleet          holmes-fleet run: pulls from the servers over SSH, keeps the incidents (standard library only)
#   investigator   python -m holmes_fleet.investigator: Holmes investigates incidents (needs the Holmes packages)
#   ui             holmes-fleet ui: the web UI (standard library only; the page is built below)
# Everything they keep is in /data (a volume).

FROM node:22.22.2-alpine AS page
WORKDIR /ui
COPY local-sre/fleet-ui/package.json local-sre/fleet-ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY local-sre/fleet-ui/ ./
RUN npm run build


FROM python:3.12-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN pip install "poetry==1.8.5" \
    && python -m venv /venv --upgrade-deps

ENV VIRTUAL_ENV=/venv PATH="/venv/bin:$PATH"
WORKDIR /src
COPY pyproject.toml poetry.lock ./
# Installs into the active /venv because poetry reuses $VIRTUAL_ENV.
RUN poetry install --no-interaction --no-ansi --no-root --only main


FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends openssh-client tini \
    && rm -rf /var/lib/apt/lists/* \
    # ssh refuses to run for a uid with no passwd entry, so the user must exist
    && useradd --system --uid 10001 --user-group --no-create-home --home-dir /tmp --shell /usr/sbin/nologin fleet \
    && mkdir /data && chown fleet:fleet /data && chmod 700 /data \
    && printf '#!/bin/sh\nexec python -m holmes_fleet "$@"\n' > /usr/local/bin/holmes-fleet \
    && chmod 755 /usr/local/bin/holmes-fleet

COPY --from=builder /venv /venv
WORKDIR /app
COPY holmes ./holmes
COPY holmes_fleet ./holmes_fleet
# the agent's own config checks, so a rule change made in the UI is checked before it is sent
COPY holmes_node ./holmes_node
COPY --from=page /ui/dist ./ui
# The filesystem is read-only at run time: compile now, or every start compiles everything again.
RUN /venv/bin/python -m compileall -q -j 0 /venv /app >/dev/null

ENV PATH="/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    HOME=/tmp \
    HOLMES_FLEET_HOME=/data \
    HOLMES_FLEET_UI_DIR=/app/ui

USER 10001
VOLUME /data

# healthy = the puller finished a round in the last 2 minutes (the investigator service has its own check)
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import json,time,sys; s=json.load(open('/data/puller.json')); sys.exit(time.time()-s['ts']>120)"

ENTRYPOINT ["tini", "--", "holmes-fleet"]
CMD ["run"]
