FROM php:8.3-cli
RUN apt-get update && apt-get install -y --no-install-recommends unzip libxml2-dev git && rm -rf /var/lib/apt/lists/*
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
WORKDIR /sp
ARG PHPSAML=4.3.0
ARG XMLSEC=3.1.3
# install the (possibly vulnerable) release under test from Packagist; disable composer's advisory block so the
# affected version can be installed for testing.
RUN composer init --no-interaction --name msc/recheck6-sp \
 && composer config --no-plugins policy.advisories.block false \
 && composer require onelogin/php-saml:$PHPSAML robrichards/xmlseclibs:$XMLSEC --no-interaction --no-progress \
 && composer show | grep -iE "php-saml|xmlseclibs"
COPY index.php /sp/index.php
CMD ["php","-S","0.0.0.0:12182","-t","/sp","/sp/index.php"]
