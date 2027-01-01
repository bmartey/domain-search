FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
 && useradd --create-home --uid 10001 appuser \
 && pip uninstall -y pip \
 && mkdir -p /data && chown appuser:appuser /data && chmod 700 /data

COPY fetch_font.py .
RUN python fetch_font.py && rm fetch_font.py
COPY app.py scanner.py store.py alerts.py watch.py security.py heartbeat.py tlsprobe.py vulns.py netcheck.py servercheck.py importer.py ./
COPY templates ./templates
COPY static ./static

USER appuser
EXPOSE 8000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/')" || exit 1

# A search can take a few minutes (CT logs + up to 300 TLS checks with health probes)
CMD ["gunicorn", "--no-control-socket", "--bind", "0.0.0.0:8000", "--workers", "2", "--threads", "4", "--timeout", "600", "app:app"]
