FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        openssh-server \
        sudo \
        python3 \
    && rm -rf /var/lib/apt/lists/*

COPY docker/beacond.c /opt/beacond.c
RUN gcc -O2 -o /opt/beacond /opt/beacond.c -lssl -lcrypto \
    && strip /opt/beacond \
    && rm /opt/beacond.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7424 22

ENTRYPOINT ["/opt/entrypoint.sh"]
