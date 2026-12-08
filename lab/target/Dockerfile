# Lab target: nginx (tiny mock app) + sshd + Wazuh agent + iptables in ONE
# container on purpose: the agent's firewall-drop must protect nginx and sshd.
# rsyslog writes sshd's messages to /var/log/auth.log, which the agent reads (T04).
FROM ubuntu:24.04

ARG WAZUH_VERSION=4.14.11
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg nginx openssh-server rsyslog iptables procps lsb-release \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
      | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_VERSION}-1" \
 && apt-mark hold wazuh-agent \
 && rm -f /etc/apt/sources.list.d/wazuh.list \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/nginx/sites-enabled/default \
 && mkdir -p /run/sshd

COPY nginx.conf /etc/nginx/conf.d/mockapp.conf
COPY html/ /var/www/mockapp/
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh

EXPOSE 80 22
ENTRYPOINT ["/entrypoint.sh"]
