# Apache (with PHP), nginx and a MySQL/MariaDB server from a Debian/Ubuntu archive, plus sshd for the credentialed
# oracle (#72). SNAPSHOT (Debian only), e.g. 20230904T000000Z, installs the packages as they were on that date.
# DB is the database server package: mysql-server on Ubuntu, mariadb-server on Debian.
ARG BASE=ubuntu:22.04
FROM ${BASE}
ARG SNAPSHOT=
ARG DB=mysql-server
RUN if [ -n "$SNAPSHOT" ]; then \
      rm -f /etc/apt/sources.list.d/debian.sources; \
      printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' "$SNAPSHOT" "$SNAPSHOT" > /etc/apt/sources.list; \
    fi \
 && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo apache2 nginx libapache2-mod-php $DB \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i 's/listen 80 default_server;/listen 8080 default_server;/; s/listen \[::\]:80 default_server;/listen [::]:8080 default_server;/' /etc/nginx/sites-available/default \
 && echo '<?php echo "ok";' > /var/www/html/index.php && rm -f /var/www/html/index.html \
 && for f in /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/mariadb.conf.d/50-server.cnf; do [ -f $f ] && sed -i 's/^bind-address.*/bind-address = 0.0.0.0/' $f; done; \
    for f in /etc/php/*/apache2/php.ini; do sed -i 's/^expose_php.*/expose_php = On/' $f; done \
 && mkdir -p /run/sshd /run/mysqld && chown mysql:mysql /run/mysqld && useradd -m -s /bin/bash audit && echo 'audit:labpass123' | chpasswd
COPY start.sh /start.sh
CMD ["/start.sh"]
