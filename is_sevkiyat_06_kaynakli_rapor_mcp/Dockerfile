FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APIFY_CONTAINER_HOST=0.0.0.0 \
    APIFY_CONTAINER_PORT=8080

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin actor

COPY --chown=actor:actor .actor /app/.actor
COPY --chown=actor:actor kaynakli_rapor_mcp_verifier.py /app/kaynakli_rapor_mcp_verifier.py
COPY --chown=actor:actor safe_url_fetcher.py /app/safe_url_fetcher.py
COPY --chown=actor:actor mcp_http_server.py /app/mcp_http_server.py
COPY --chown=actor:actor README.md /app/README.md

USER actor

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"]

CMD ["python3", "mcp_http_server.py"]
