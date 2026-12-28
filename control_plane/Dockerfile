FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY control_plane/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY control_plane/app.py .
COPY control_plane/email_delivery.py .
COPY control_plane/billing.py .
COPY license_verifier.py ./license_verifier.py
COPY control_plane/migrations ./migrations
COPY control_plane/web ./web
EXPOSE 8100
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8100"]
