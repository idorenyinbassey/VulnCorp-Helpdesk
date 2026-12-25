# VulnCorp Helpdesk - isolated local lab image.
FROM php:8.2-apache

RUN docker-php-ext-install mysqli \
    && a2enmod rewrite

WORKDIR /var/www/html

# .dockerignore removes deployment metadata, database seed SQL, and secrets.
COPY . /var/www/html/

RUN chown -R www-data:www-data /var/www/html \
    && chmod -R 755 /var/www/html \
    && mkdir -p /var/www/html/uploads \
    && chown www-data:www-data /var/www/html/uploads \
    && chmod 770 /var/www/html/uploads

EXPOSE 80
