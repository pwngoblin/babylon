# sshd whose only host key is 1024-bit RSA, for ssh-keys' "SSH Host Key Shorter Than 2048 Bits". OpenSSH 9.1+ refuses
# RSA keys under 1024 bits (RequiredRSASize), so 1024 is the shortest a current server will load. No user can log in.
FROM alpine:3.20
RUN apk add --no-cache openssh-server \
 && rm -f /etc/ssh/ssh_host_* \
 && ssh-keygen -q -t rsa -b 1024 -N "" -f /etc/ssh/ssh_host_rsa_key \
 && printf 'HostKey /etc/ssh/ssh_host_rsa_key\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers nobody-at-all\n' > /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
