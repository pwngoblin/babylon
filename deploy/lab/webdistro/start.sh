#!/bin/sh
# Start the servers. The database gets a remote user so it sends its handshake (and version) to the scanner instead of
# "host not allowed"; nothing is granted to it.
apache2ctl start
nginx
mysqld_safe >/dev/null 2>&1 &
i=0; until mysqladmin ping >/dev/null 2>&1 || [ $i -ge 60 ]; do i=$((i+1)); sleep 1; done
mysql -uroot -e "CREATE USER IF NOT EXISTS 'lab'@'%' IDENTIFIED BY 'labpass123';" || echo "start.sh: could not create the lab user" >&2
exec /usr/sbin/sshd -D -e
