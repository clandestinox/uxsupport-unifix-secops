FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        nmap sshpass openssh-client curl wget gnupg ca-certificates && \
    rm -rf /var/lib/apt/lists/*

RUN (curl -fsSL -o /tmp/trivy.deb \
        https://github.com/aquasecurity/trivy/releases/download/v0.58.0/trivy_0.58.0_Linux-64bit.deb && \
     dpkg -i /tmp/trivy.deb && rm -f /tmp/trivy.deb) || \
    (wget -qO- https://aquasecurity.github.io/trivy-repo/deb/public.key | \
        gpg --dearmor -o /usr/share/keyrings/trivy.gpg && \
     echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" > /etc/apt/sources.list.d/trivy.list && \
     apt-get update && \
     apt-get install -y --no-install-recommends trivy) || \
    echo "WARNING: trivy no se pudo instalar"; \
    trivy --version || true

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
