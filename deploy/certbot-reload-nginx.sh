#!/bin/sh
# Install as /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh (mode 755).
# certbot runs it after each successful renewal.
set -eu
nginx -t
systemctl reload nginx
