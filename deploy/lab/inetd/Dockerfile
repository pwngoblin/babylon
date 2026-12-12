# Legacy inetd services from xinetd: echo (BBL-TCP-0004), daytime (BBL-TCP-0005) and chargen (BBL-TCP-0003) built in, and
# telnet (telnet-service) from inetutils telnetd, whose "login" is /bin/false: the service is present, nobody can log in.
# Also rexec/rlogin/rsh (BBL-RSVC-0001) with no .rhosts or hosts.equiv anywhere, so no host is trusted, finger
# (BBL-TCP-0006), and chargen over UDP (BBL-UDP-0003).
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends xinetd inetutils-telnetd rsh-server fingerd finger && rm -rf /var/lib/apt/lists/*
COPY xinetd.conf /etc/xinetd.conf
CMD ["xinetd", "-dontfork", "-filelog", "/dev/stderr", "-f", "/etc/xinetd.conf"]
