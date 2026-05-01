FROM python:3.11-slim

WORKDIR /app

# Install ssh-keygen (needed to generate a realistic host key)
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Install Paramiko for SSH protocol handling
RUN pip install --no-cache-dir paramiko

# Copy app code
COPY honeypot.py logger.py README.md analysis.md ./

# Create logs + keys dirs
RUN mkdir -p /app/logs /app/keys \
    && ssh-keygen -t rsa -b 2048 -f /app/keys/ssh_host_rsa_key -N ""

EXPOSE 22

CMD ["python", "-u", "honeypot.py"]