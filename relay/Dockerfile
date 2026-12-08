FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/data \
    PATH="/usr/local/bin:/data/.local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash ca-certificates curl libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 -r relay && useradd -u 1000 -g 1000 -r -d /data -m relay

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install official Antigravity CLI (`agy`) so the container polls 24/7 independently
RUN mkdir -p /opt/agy-bin \
    && HOME=/opt/agy-bin curl -fsSL https://antigravity.google/cli/install.sh | bash \
    && if [ -x /opt/agy-bin/.local/bin/agy ]; then mv /opt/agy-bin/.local/bin/agy /usr/local/bin/agy; fi \
    && rm -rf /opt/agy-bin

COPY server.py .
COPY static ./static

RUN mkdir -p /data && chown -R relay:relay /data /app

USER relay
VOLUME ["/data"]
EXPOSE 8780

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8780", "--no-access-log"]
