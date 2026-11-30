# syntax=docker/dockerfile:1
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY evse_bridge ./evse_bridge
COPY mapping.yml ./
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin bridge \
 && mkdir -p /data/events \
 && chown bridge /data/events
USER bridge
CMD ["python", "-m", "evse_bridge"]
