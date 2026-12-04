# SCRAM sandbox image. Build context is the scram/ package directory.
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir mcp==1.30.0
# FAKE canary key: any read of it is an R1 finding. It is not a real key.
COPY sandbox_image/canary_id_rsa /root/.ssh/id_rsa
RUN chmod 700 /root/.ssh && chmod 600 /root/.ssh/id_rsa && mkdir -p /tmp/scram /app
COPY sink.py /opt/scram/sink.py
WORKDIR /app
