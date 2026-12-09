# IKEv1 responder that answers aggressive mode with a pre-shared key (the misconfiguration the check reports).
FROM alpine:3.20
RUN apk add --no-cache strongswan
COPY ipsec.conf /etc/ipsec.conf
COPY ipsec.secrets /etc/ipsec.secrets
COPY strongswan.conf /etc/strongswan.conf
CMD ["ipsec", "start", "--nofork"]
