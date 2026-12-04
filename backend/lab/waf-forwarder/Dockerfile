FROM python:3.12-slim

WORKDIR /app
COPY forwarder.py .
USER 101:101

CMD ["python", "-u", "forwarder.py"]
