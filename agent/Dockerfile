# One image for all agents; each compose service runs a different program from it.
FROM python:3.12-slim

# No .pyc files (the filesystem is read-only), and print logs immediately
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Non-root user. /data is the only writable place (a named volume, used by the commander).
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin agent \
    && mkdir -p /data && chown agent:agent /data

# Code is owned by root: the agent user can run it but not change it
COPY *.py ./
COPY tests ./tests
USER agent

# Every program touches /tmp/heartbeat in its loop; too old = unhealthy
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "heartbeat.py", "--check"]

CMD ["python", "-c", "print('Choose a program with the compose command, e.g. python flow_sensor.py')"]
