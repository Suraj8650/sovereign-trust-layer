
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Install dependencies
COPY requirements.txt /app/requirements.txt

RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy all gateway application modules
COPY main.py /app/main.py
COPY action_authorization.py /app/action_authorization.py
COPY agent_identity.py /app/agent_identity.py

# Fail the build immediately if a required module is missing
RUN python -c "import os; assert os.path.isfile('/app/main.py'); assert os.path.isfile('/app/action_authorization.py'); assert os.path.isfile('/app/agent_identity.py')"

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
