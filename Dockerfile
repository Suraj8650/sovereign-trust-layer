FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=10001:10001 main.py .
COPY --chown=10001:10001 gateway_database.py .
COPY --chown=10001:10001 action_authorization.py .
COPY --chown=10001:10001 action_adapters.py .
COPY --chown=10001:10001 agent_identity.py .
COPY --chown=10001:10001 delegated_authority.py .
COPY --chown=10001:10001 tenant_control_plane.py .
COPY --chown=10001:10001 tenant_credential_admin.py .
COPY --chown=10001:10001 tenant_provider_credentials.py .
COPY --chown=10001:10001 execution_outbox.py .
COPY --chown=10001:10001 identity_auth.py .
COPY --chown=10001:10001 audit_integrity.py .
COPY --chown=10001:10001 postgres_audit_integrity.py .
COPY --chown=10001:10001 readiness_checks.py .
COPY --chown=10001:10001 audit_anchoring.py .
COPY --chown=10001:10001 audit_ots.py .
COPY --chown=10001:10001 license_verification.py .
COPY --chown=10001:10001 console ./console

RUN groupadd --system --gid 10001 trust \
    && useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin trust \
    && mkdir -p /var/lib/trust /var/log/trust \
    && python -c "import main; print('Gateway imports validated')" \
    && chown -R 10001:10001 /var/lib/trust /var/log/trust

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=3)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
