# A DNS server that answers recursive queries for any name (it returns a fixed address): the BBL "dns-recursion" check
# should fire. Loopback only; it never contacts the internet (no-resolv).
FROM alpine:3.19
RUN apk add --no-cache dnsmasq
COPY dnsmasq.conf /etc/dnsmasq.conf
EXPOSE 53/tcp 53/udp
CMD ["dnsmasq", "-k", "-C", "/etc/dnsmasq.conf"]
