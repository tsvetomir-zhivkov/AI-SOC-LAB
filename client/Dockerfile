FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends software-properties-common gpg-agent \ 
    && add-apt-repository -y ppa:oisf/suricata-stable \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
    suricata jq openssh-server python3 iproute2 tcpdump nano \
    && rm -rf /var/lib/apt/lists/*

COPY local.rules /etc/suricata/rules/local.rules
RUN suricata-update --local /etc/suricata/rules/local.rules

RUN useradd -m -s /bin/bash lab \
    && echo 'lab:lab' | chpasswd \
    && mkdir -p /run/sshd \
    && printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/lab.conf

RUN mkdir -p /srv && echo '<h1>Lab client</h1>' > /srv/index.html

COPY start.sh /start.sh
RUN chmod +x /start.sh
CMD ["/start.sh"]