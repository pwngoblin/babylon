# nginx with stub_status open (BBL-HTTP-0003) and the site behind HTTP Basic authentication on plain HTTP (BBL-HTTP-0021).
FROM nginx:1.27-alpine
COPY default.conf /etc/nginx/conf.d/default.conf
# one lab user with a random password nobody knows: the check only needs the 401 and its Basic challenge
RUN apk add --no-cache openssl && printf 'lab:%s\n' "$(openssl passwd -apr1 "$(openssl rand -hex 16)")" > /etc/nginx/htpasswd \
 && apk del openssl
