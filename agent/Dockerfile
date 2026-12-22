# One image for all agents; each compose service runs a different program from it.
FROM python:3.12-slim

# No .pyc files (the filesystem is read-only), and print logs immediately
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# The sensors in sensors/ import the shared modules from /app
ENV PYTHONPATH=/app

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# ssh client: the executor changes the router's firewall over SSH (only it has a key)
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Non-root user. /data is the only writable place (a named volume, used by the commander).
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin agent \
    && mkdir -p /data && chown agent:agent /data

# Code is owned by root: the agent user can run it but not change it
COPY *.py ./
COPY sensors ./sensors
COPY tests ./tests
USER agent

# Every program touches /tmp/heartbeat in its loop; too old = unhealthy
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "heartbeat.py", "--check"]

CMD ["python", "-c", "print('Choose a program with the compose command, e.g. python flow_sensor.py')"]
