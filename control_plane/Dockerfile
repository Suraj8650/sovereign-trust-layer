FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY control_plane/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY control_plane/app.py .
COPY control_plane/email_delivery.py .
COPY control_plane/billing.py .
COPY license_verifier.py ./license_verifier.py
COPY metrics_support.py ./metrics_support.py
COPY control_plane/migrations ./migrations
COPY control_plane/web ./web
RUN groupadd --system --gid 10001 sovereign && useradd --system --uid 10001 --gid 10001 --home-dir /app sovereign \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8100
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8100"]
