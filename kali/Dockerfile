FROM kalilinux/kali-rolling

# Tells the installer never to ask questions
ENV DEBIAN_FRONTEND=noninteractive

RUN echo 'deb http://kali.download/kali kali-rolling main contrib non-free non-free-firmware' \
      > /etc/apt/sources.list \
    && echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80retries \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        unzip nmap hydra openssh-client curl iputils-ping netcat-openbsd ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY rockyou.txt.zip /usr/share/wordlists/
RUN unzip /usr/share/wordlists/rockyou.txt.zip

WORKDIR /root
