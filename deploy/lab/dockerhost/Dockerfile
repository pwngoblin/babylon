# Lab host for the container image audit (#147): Docker-in-Docker with sshd. The audit user is in the docker group
# (what --audit-images needs) and has no sudo. Runs privileged (dockerd needs it); for the local lab only.
ARG DIND=docker:dind
FROM ${DIND}
RUN apk add --no-cache openssh-server \
 && ssh-keygen -A \
 && adduser -D -s /bin/sh audit && echo 'audit:labpass123' | chpasswd \
 && addgroup audit docker \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
COPY start.sh /start.sh
ENTRYPOINT ["/bin/sh", "/start.sh"]
