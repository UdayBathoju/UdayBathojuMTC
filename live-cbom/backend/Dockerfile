FROM python:3.13-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates bind9-dnsutils && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .
RUN useradd --system --uid 10001 cbom
USER 10001
CMD ["sh","-c","uvicorn main:app --host 0.0.0.0 --port ${PORT:-8080} --limit-concurrency 16"]

