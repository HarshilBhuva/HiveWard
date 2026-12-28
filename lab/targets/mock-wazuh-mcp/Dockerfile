# LAB-ONLY MOCK WAZUH MCP SERVER
FROM python:3.13-alpine

LABEL hiveward.managed="true"
LABEL hiveward.component="mock-wazuh-mcp"

WORKDIR /app
COPY server.py /app/server.py

ENV MOCK_WAZUH_HOST=0.0.0.0
ENV MOCK_WAZUH_PORT=8090

HEALTHCHECK --interval=5s --timeout=3s --retries=5 --start-period=3s \
  CMD ["wget", "-qO-", "http://127.0.0.1:8090/health"]

CMD ["python3", "/app/server.py"]
