# Telegram OSINT bot — reproducible image built from the pinned lockfile.
#
#   docker build -t osint-bot .
#   docker compose up -d          # see docker-compose.yml
#
# With theHarvester wired in (own venv, same layout as the host install):
#   docker build --build-arg WITH_HARVESTER=true -t osint-bot .
FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# The bot's venv lives at /app/.venv because services/tooling.py resolves
# the sherlock binary there (SHERLOCK_BIN = ROOT/.venv/bin/sherlock).
COPY requirements.lock.txt .
RUN python -m venv /app/.venv \
    && /app/.venv/bin/pip install --no-cache-dir -r requirements.lock.txt

# Optional: theHarvester in its own venv (tools/.venv-h) — its hard-pinned
# dependencies would conflict with the bot's, hence the isolation.
ARG WITH_HARVESTER=false
RUN if [ "$WITH_HARVESTER" = "true" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends git \
        && rm -rf /var/lib/apt/lists/* \
        && git clone --depth 1 https://github.com/laramies/theHarvester tools/theHarvester \
        && python -m venv tools/.venv-h \
        && tools/.venv-h/bin/pip install --no-cache-dir ./tools/theHarvester; \
    fi

COPY . .

# Unprivileged runtime user; data/ and logs/ are the writable mounts.
RUN useradd -m botuser \
    && mkdir -p data logs \
    && chown -R botuser:botuser /app
USER botuser

# Keep the SQLite DB and the MTProto session on the mounted volume,
# never inside the container layer.
ENV DB_PATH=data/osint.db \
    TG_SESSION=data/mtproto
VOLUME ["/app/data", "/app/logs"]

CMD ["/app/.venv/bin/python", "main.py"]
