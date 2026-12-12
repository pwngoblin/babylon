# vsftpd 3.0.2 (the vsftpd-version-cves expectation needs this version) with anonymous, read-only login: ftp-anon.
# fauria/vsftpd has no setting for anonymous access (the ANONYMOUS_ACCESS variable the lab used did nothing: the
# server answered "530 Login incorrect"), so the config is changed here.
FROM fauria/vsftpd
RUN sed -i 's/^anonymous_enable=NO/anonymous_enable=YES/' /etc/vsftpd/vsftpd.conf \
 && printf 'no_anon_password=YES\nanon_root=/var/ftp\nanon_upload_enable=NO\nanon_mkdir_write_enable=NO\n' >> /etc/vsftpd/vsftpd.conf \
 && mkdir -p /var/ftp/pub && echo "Babylon lab: public file readable without credentials" > /var/ftp/pub/README.txt \
 && chmod 555 /var/ftp
