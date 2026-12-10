# php:8.3-cli with the SOAP extension, which SimpleSAMLphp's SOAP client (HTTP-Artifact resolution) needs
FROM php:8.3-cli
RUN apt-get update && apt-get install -y libxml2-dev && docker-php-ext-install soap && apt-get clean
