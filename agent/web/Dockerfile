# The web page (lab-web). Build context: ./agent  (docker-compose.yml: dockerfile web/Dockerfile)
# Only the files it needs are copied, BY NAME: never "COPY . ." (agent/.env has the API keys).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# The same folder layout as the agents' image, so approvals.py finds its modules
ENV PYTHONPATH=/app:/app/DB:/app/LLM:/app/Commander:/app/Executor:/app/prompts:/app/administrator:/app/web

WORKDIR /app
COPY web/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Non-root user with the same uid as the agents (the owner of data/soc.db)
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin web \
    && mkdir -p /data && chown web:web /data

# approvals.answer() and what it imports (no SSH is done by it; there is no key in this image)
COPY heartbeat.py ./
COPY DB/db.py DB/redis_bus.py ./DB/
COPY LLM/untrusted.py LLM/schemas.py ./LLM/
COPY Commander/trust.py ./Commander/
COPY Executor/executor.py Executor/firewall.py ./Executor/
COPY prompts/network.py ./prompts/
COPY administrator/approvals.py ./administrator/
# The page itself
COPY web/app.py web/queries.py ./web/
COPY web/templates ./web/templates
COPY web/static ./web/static
USER web

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4)"]

CMD ["python", "web/app.py"]
