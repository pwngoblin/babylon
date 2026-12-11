# Apache 2.4 with mod_status and mod_info open to everyone and WebDAV on the document root: three common
# misconfigurations of a real Apache (BBL-HTTP-0001 server-status, BBL-HTTP-0002 server-info, BBL-HTTP-0022 PUT/DELETE).
FROM httpd:2.4.62-alpine
RUN sed -i -e 's/^#\(LoadModule info_module\)/\1/' -e 's/^#\(LoadModule dav_module\)/\1/' \
        -e 's/^#\(LoadModule dav_fs_module\)/\1/' conf/httpd.conf \
 && echo 'Include conf/lab-misconf.conf' >> conf/httpd.conf \
 && mkdir -p var && chown daemon:daemon var htdocs
COPY lab-misconf.conf conf/lab-misconf.conf
