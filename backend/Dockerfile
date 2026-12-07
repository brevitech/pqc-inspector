# Build context: repository root (needs shared/rules). Debian trixie ships OpenSSL 3.5 (ML-KEM hybrid groups).
FROM python:3.15-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && openssl version | grep -E "OpenSSL 3\.([5-9]|[1-9][0-9])" \
 && useradd --create-home --uid 1000 app

WORKDIR /srv
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY shared/rules ./shared/rules
COPY backend/app ./app
COPY backend/integration_pq.py .

USER app
ENV PORT=7860 PYTHONUNBUFFERED=1 TRUSTED_PROXY_HOPS=1
EXPOSE 7860
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT} --no-server-header --timeout-graceful-shutdown 5"]
