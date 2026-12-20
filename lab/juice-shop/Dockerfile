FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    LAB_WEB_HOST=0.0.0.0 \
    LAB_WEB_PORT=3002 \
    LAB_WEB_LOG=/app/collector/data/web-access-juice.jsonl \
    LAB_WEB_HOSTNAME=JUICE-SHOP-01 \
    LAB_WEB_TRUST_PROXY_HEADERS=1 \
    JUICE_UPSTREAM=http://juice-shop:3000

WORKDIR /app
COPY lab/juice-shop/proxy.py /app/lab/juice-shop/proxy.py

EXPOSE 3002
CMD ["python", "lab/juice-shop/proxy.py"]
