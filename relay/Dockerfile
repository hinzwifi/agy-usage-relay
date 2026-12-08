FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r relay && useradd -r -g relay relay

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py .

USER relay
EXPOSE 8780

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8780", "--no-access-log"]
