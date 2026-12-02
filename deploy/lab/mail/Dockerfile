# Deliberately weak mail server for the lab: SMTP, POP3 and IMAP with no TLS at all, and SMTP VRFY enabled.
# It exists to exercise the BBL-TCP-0002 / 0008 / 0009 / 0010 checks against real software. Binds to loopback only.
FROM alpine:3.19
RUN apk add --no-cache postfix dovecot dovecot-pop3d \
 && adduser -D -u 1000 lab \
 && postconf -e 'myhostname=lab.test' 'inet_interfaces=all' 'inet_protocols=ipv4' 'smtpd_tls_security_level=none' \
      'disable_vrfy_command=no' 'mydestination=lab.test, localhost' \
 && echo 'root: lab' >> /etc/postfix/aliases && newaliases
COPY dovecot.conf /etc/dovecot/dovecot.conf
COPY start.sh /start.sh
RUN chmod +x /start.sh
EXPOSE 25 110 143
CMD ["/start.sh"]
