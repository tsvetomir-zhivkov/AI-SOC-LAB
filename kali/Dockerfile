FROM kalilinux/kali-rolling

# Tells the installer never to ask questions
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap hydra curl iputils-ping netcat-openbsd ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY passwords.txt /root/passwords.txt

WORKDIR /root
