# An authoritative name server that hands its zone to anyone (AXFR): the BBL "dns-zone-transfer" check should fire.
# Published on TCP/53 only; the recursive dns-open target owns UDP/53. Loopback only.
FROM alpine:3.19
RUN apk add --no-cache dnsmasq
COPY dnsmasq.conf /etc/dnsmasq.conf
EXPOSE 53/tcp
CMD ["dnsmasq", "-k", "-C", "/etc/dnsmasq.conf"]
