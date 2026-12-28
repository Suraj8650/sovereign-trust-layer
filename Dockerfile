
FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY action_authorization.py .
COPY agent_identity.py .
COPY tenant_control_plane.py .
COPY tenant_credential_admin.py .
COPY identity_auth.py .
COPY audit_integrity.py .
COPY audit_anchoring.py .
COPY license_verifier.py .
COPY metrics_support.py .

RUN python -c "import main; print('Gateway imports validated')"

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
