FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CW_HOST=0.0.0.0 \
    CW_PORT=8080 \
    CW_DB_PATH=/data/contractwatch.db

WORKDIR /app

RUN mkdir -p /data && useradd -r -u 1001 contractwatch && chown -R contractwatch:contractwatch /data /app

COPY --chown=contractwatch:contractwatch contractwatch/ /app/contractwatch/
COPY --chown=contractwatch:contractwatch run.py /app/run.py

USER contractwatch

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -u -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

CMD ["python3", "-u", "run.py"]
