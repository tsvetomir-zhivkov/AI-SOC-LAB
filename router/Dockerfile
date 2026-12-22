FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Download packages
RUN apt-get update \
    && apt-get install -y --no-install-recommends software-properties-common gpg-agent \ 
    && add-apt-repository -y ppa:oisf/suricata-stable \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
    suricata jq logrotate tcpdump nano nftables iputils-ping iproute2 openssh-server \
    && rm -rf /var/lib/apt/lists/*

# SSH server ONLY for the executor: management address, key only, one forced command
# (sshd_config, fw_action). Without the keys mounted, start.sh does not start it.
COPY sshd_config /etc/ssh/sshd_config
COPY fw_lib.sh /usr/local/sbin/fw_lib.sh
COPY fw_action /usr/local/sbin/fw_action
RUN chmod 755 /usr/local/sbin/fw_action && chmod 644 /usr/local/sbin/fw_lib.sh \
    && rm -f /etc/ssh/ssh_host_*

# Determine the protected network (Suricata)
# The router's public IP is part of what we protect: scans of it should raise alerts too
RUN sed -i 's|^\(\s*\)HOME_NET: .*|\1HOME_NET: "[10.10.10.0/24,10.10.20.254]"|' /etc/suricata/suricata.yaml

# Use local rules
COPY suricata.rules /etc/suricata/rules/local.rules
RUN suricata-update --local /etc/suricata/rules/local.rules

# Copy firewall rules
COPY firewall.nft /etc/lab/firewall.nft
COPY export_state.sh /usr/local/bin/export_state.sh
COPY logrotate.conf /etc/logrotate.d/suricata-lab
COPY start.sh /start.sh
RUN chmod +x /start.sh /usr/local/bin/export_state.sh
CMD ["/start.sh"]