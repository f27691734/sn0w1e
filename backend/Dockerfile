FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY fonts /opt/audit-fonts
RUN groupadd --gid 10001 audit && useradd --uid 10001 --gid audit audit \
    && install -d -o audit -g audit -m 0700 /data/uploads \
    && touch /data/uploads/.volume-initialized \
    && chown audit:audit /data/uploads/.volume-initialized
RUN install -d -o audit -g audit -m 0700 /data/reports \
    && touch /data/reports/.volume-initialized && chown audit:audit /data/reports/.volume-initialized
COPY --chown=audit:audit pyproject.toml alembic.ini ./
COPY --chown=audit:audit app ./app
COPY --chown=audit:audit alembic ./alembic
COPY --chown=audit:audit sn0w1e_runtime/skills ./sn0w1e_runtime/skills
RUN chmod -R a+rX sn0w1e_runtime/skills
RUN --mount=type=secret,id=build_ca \
    if [ -r /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi \
    && pip install --no-cache-dir .
USER audit
