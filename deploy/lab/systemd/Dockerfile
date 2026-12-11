# Lab host with a real systemd (PID 1) for the service-enablement hardening rules (#91): avahi, rpcbind and auditd
# are enabled, AppArmor is not installed. Needs --privileged and the host cgroup namespace; local lab only.
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv openssh-server sudo avahi-daemon rpcbind auditd >/dev/null \
 && useradd -m -s /bin/bash audit && echo 'audit:labpass123' | chpasswd \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && systemctl enable ssh avahi-daemon rpcbind auditd >/dev/null 2>&1; true
CMD ["/sbin/init"]
