
services:
  gateway:
    build: ./services/gateway
    ports:
      - "8000:8000"
    environment:
      OPA_URL: http://opa:8181
      AI_URL: http://mock-ai:9000
      AUDIT_FILE: /var/log/trust/audit.jsonl
    depends_on:
      - opa
      - mock-ai
    volumes:
      - audit-data:/var/log/trust

  opa:
    image: openpolicyagent/opa:1.0.0
    command:
      - run
      - --server
      - --addr=0.0.0.0:8181
      - /policies
    ports:
      - "8181:8181"
    volumes:
      - ./policies:/policies:ro

  mock-ai:
    build: ./services/mock-ai
    expose:
      - "9000"

volumes:
  audit-data:
  
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

