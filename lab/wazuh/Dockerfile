ARG WAZUH_VERSION=4.14.11
FROM wazuh/wazuh-manager:${WAZUH_VERSION}

RUN dnf install -y iptables-nft && dnf clean all

COPY ossec.conf /wazuh-config-mount/etc/ossec.conf
COPY --chmod=755 filebeat-run /etc/services.d/filebeat/run
COPY --chown=root:wazuh integrations/ /wazuh-config-mount/integrations/
COPY --chmod=755 lab-entrypoint /usr/local/bin/lab-entrypoint
COPY --chmod=755 lab-enrollment /etc/cont-init.d/1-lab-enrollment

ENTRYPOINT ["/usr/local/bin/lab-entrypoint"]
