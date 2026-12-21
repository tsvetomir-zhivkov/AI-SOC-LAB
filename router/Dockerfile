FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Download packages
RUN apt-get update \
    && apt-get install -y --no-install-recommends software-properties-common gpg-agent \ 
    && add-apt-repository -y ppa:oisf/suricata-stable \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
    suricata jq openssh-server tcpdump nano nftables iputils-ping iproute2\
    && rm -rf /var/lib/apt/lists/*

# Enable SSH login
RUN useradd -m -s /bin/bash router \
    && echo 'router:router' | chpasswd \
    && mkdir -p /run/sshd \
    && printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/lab.conf

# Determine the protected network (Suricata)
# The router's public IP is part of what we protect: scans of it should raise alerts too
RUN sed -i 's|^\(\s*\)HOME_NET: .*|\1HOME_NET: "[10.10.10.0/24,10.10.20.254]"|' /etc/suricata/suricata.yaml

# Download ET Open rules
#RUN suricata-update

# Use local rules
COPY local.rules /etc/suricata/rules/local.rules
RUN suricata-update --local /etc/suricata/rules/local.rules

# Copy firewall rules
COPY firewall.nft /etc/lab/firewall.nft
COPY export_state.sh /usr/local/bin/export_state.sh
COPY start.sh /start.sh
RUN chmod +x /start.sh /usr/local/bin/export_state.sh
CMD ["/start.sh"]