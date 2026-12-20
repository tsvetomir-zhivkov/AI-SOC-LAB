FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
    openssh-server openssh-client python3 iproute2 tcpdump nano iputils-ping\
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash lab \
    && echo 'lab:lab' | chpasswd \
    && mkdir -p /run/sshd \
    && printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/lab.conf
    
RUN mkdir -p /srv && echo '<h1>Lab client</h1>' > /srv/index.html

COPY start.sh /start.sh
RUN chmod +x /start.sh
CMD ["/start.sh"]