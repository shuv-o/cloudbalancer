# =============================================================================
# CloudBalancer node agent. Runs on gateway nodes B and C beside the gateway
# container, sharing its config, certificate and control volumes. See
# cloudbalancer_agent.py for what it can and cannot do.
# =============================================================================
FROM python:3.12-alpine

# uid 10001, the same as the management container on node A: the volumes it
# writes (conf.d, certificates, the watcher's control directory) are set up
# for that user on every node, so one provisioning step fits all three.
# The mount points are created and owned here because a named volume created
# fresh inherits the ownership of the image directory behind it: that is what
# lets the agent write certificates and control requests on a new node with no
# manual chown, exactly as the management image does on node A.
RUN addgroup -S -g 10001 cloudbalancer \
    && adduser -S -G cloudbalancer -u 10001 cloudbalancer \
    && mkdir -p /var/lib/cloudbalancer-agent /var/run/cloudbalancer \
        /etc/nginx/ssl /etc/nginx/client-ca /etc/letsencrypt \
    && chown cloudbalancer:cloudbalancer /var/lib/cloudbalancer-agent \
        /var/run/cloudbalancer /etc/nginx/ssl /etc/nginx/client-ca /etc/letsencrypt

COPY cloudbalancer_agent.py /usr/local/bin/cloudbalancer_agent.py

USER cloudbalancer
ENTRYPOINT ["python3", "-u", "/usr/local/bin/cloudbalancer_agent.py"]
