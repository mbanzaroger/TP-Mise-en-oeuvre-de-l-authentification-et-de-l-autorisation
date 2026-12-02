FROM php:8.3-apache

# Extensions PHP et modules Apache (TLS, redirection, en-têtes de sécurité)
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && docker-php-ext-install pdo_mysql \
 && a2enmod ssl rewrite headers

# Certificat auto-signé généré à la construction de l'image
COPY scripts/generate-cert.sh /usr/local/bin/generate-cert.sh
RUN sh /usr/local/bin/generate-cert.sh /etc/ssl/rbac

# Virtual hosts : HTTP -> HTTPS, puis HTTPS
COPY docker/apache-ssl.conf /etc/apache2/sites-available/000-default.conf
ENV SERVER_NAME=localhost \
    HTTPS_URL=https://localhost:8443 \
    HSTS_BY_SERVER=1

COPY . /var/www/html/
