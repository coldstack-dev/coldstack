FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/coldmemory

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 coldmemory

WORKDIR /app
COPY memory /app/memory

RUN pip install --no-cache-dir --no-deps /app/memory \
    && rm -rf /app/memory \
    && mkdir -p /opt/coldmemory-sample /data/store \
    && printf '# ColdMemory Sample Note\n\nColdMemory indexes plain Markdown locally with zero runtime dependencies and verifies every file:line quote against live disk.\n' > /opt/coldmemory-sample/welcome.md \
    && chown -R coldmemory:coldmemory /opt/coldmemory-sample /data

USER coldmemory
RUN coldmemory init /opt/coldmemory-sample --store /data/store --clients none >/dev/null

VOLUME ["/data/store"]
ENTRYPOINT ["coldmemory", "mcp", "--local-unsigned", "--store", "/data/store"]
CMD ["--tools", "memory_ask"]
