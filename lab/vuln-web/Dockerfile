# Deliberately vulnerable lab target. Authorized lab use only.
# Never publish this beyond the isolated lab networks.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    LAB_WEB_HOST=0.0.0.0 \
    LAB_WEB_PORT=8088 \
    LAB_WEB_LOG=/app/collector/data/web-access-lab.jsonl \
    LAB_WEB_HOSTNAME=LAB-WEB-01 \
    LAB_WEB_TRUST_PROXY_HEADERS=1

WORKDIR /app
COPY lab/vuln-web/app.py /app/lab/vuln-web/app.py

EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/health', timeout=2)"

CMD ["python", "lab/vuln-web/app.py"]
