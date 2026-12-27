


FROM openpolicyagent/opa:1.0.0 AS opa

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV OPA_URL=http://127.0.0.1:8181
ENV AI_URL=http://127.0.0.1:9000

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --from=opa /opa /usr/local/bin/opa

COPY main.py .
COPY action_authorization.py .
COPY agent_identity.py .
COPY tenant_control_plane.py .
COPY tenant_credential_admin.py .
COPY mock_ai.py .
COPY trust.rego .
COPY start.sh .

RUN chmod +x /app/start.sh

RUN python -m py_compile \
    main.py \
    action_authorization.py \
    agent_identity.py \
    tenant_control_plane.py \
    tenant_credential_admin.py \
    mock_ai.py

EXPOSE 8000

CMD ["/bin/sh", "/app/start.sh"]
