FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml .
COPY app/ app/
COPY migrations/ migrations/
COPY tools/ tools/
COPY alembic.ini .
RUN pip install --no-cache-dir .
EXPOSE 8000
