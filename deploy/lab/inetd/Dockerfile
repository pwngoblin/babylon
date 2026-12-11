# Legacy inetd services from xinetd: echo (BBL-TCP-0004), daytime (BBL-TCP-0005) and chargen (BBL-TCP-0003) built in, and
# telnet (telnet-service) from inetutils telnetd, whose "login" is /bin/false: the service is present, nobody can log in.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends xinetd inetutils-telnetd && rm -rf /var/lib/apt/lists/*
COPY xinetd.conf /etc/xinetd.conf
CMD ["xinetd", "-dontfork", "-filelog", "/dev/stderr", "-f", "/etc/xinetd.conf"]
