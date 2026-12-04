FROM python:3.12-slim

# Non-root user for safety.
RUN useradd -m -u 10001 redteam

WORKDIR /app

# Install deps first (better layer caching).
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App code + vendored knowledge base.
COPY redteam/ ./redteam/

# Config + run artifacts are mounted as volumes at runtime.
RUN mkdir -p /app/config /app/runs && chown -R redteam:redteam /app
USER redteam

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8666

# Simple healthcheck against the API.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8666/api/health',timeout=3).status==200 else 1)"

# Bind 0.0.0.0 so the port is reachable outside the container.
CMD ["python", "-m", "redteam", "serve", "--host", "0.0.0.0", "--port", "8666"]
