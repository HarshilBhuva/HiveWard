# LAB-ONLY benign deterministic red-team trigger runner (one-shot container).
FROM python:3.13-alpine

LABEL hiveward.managed="true" \
      hiveward.component="redteam-runner"

RUN apk add --no-cache openssh-client sshpass curl

WORKDIR /app
COPY scenarios.py /app/scenarios.py

ENTRYPOINT ["python3", "/app/scenarios.py"]
