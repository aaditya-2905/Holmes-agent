# Holmes fleet control plane. Build context is the repo root:
#   docker build -f local-sre/fleet.Dockerfile .
# Normally used through ./fleet (docker-compose.fleet.yaml).
#
# Only the Python standard library and the OpenSSH client: the control plane
# connects to servers over SSH and keeps everything in /data (a volume).

FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends openssh-client tini \
    && rm -rf /var/lib/apt/lists/* \
    # ssh refuses to run for a uid with no passwd entry, so the user must exist
    && useradd --system --uid 10001 --user-group --no-create-home --home-dir /tmp --shell /usr/sbin/nologin fleet \
    && mkdir /data && chown fleet:fleet /data && chmod 700 /data \
    && printf '#!/bin/sh\nexec python -m holmes_fleet "$@"\n' > /usr/local/bin/holmes-fleet \
    && chmod 755 /usr/local/bin/holmes-fleet

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    HOME=/tmp \
    HOLMES_FLEET_HOME=/data

WORKDIR /app
COPY holmes_fleet ./holmes_fleet

USER 10001
VOLUME /data

# healthy = the puller finished a round in the last 2 minutes
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import json,time,sys; s=json.load(open('/data/puller.json')); sys.exit(time.time()-s['ts']>120)"

ENTRYPOINT ["tini", "--", "holmes-fleet"]
CMD ["run"]
