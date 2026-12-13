FROM python:3.12-slim
ARG SAC_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libxml2-dev libxslt1-dev libxmlsec1-dev libxmlsec1-openssl xmlsec1 gcc zlib1g-dev openssl \
    && rm -rf /var/lib/apt/lists/*
RUN CFLAGS="-Wno-error=incompatible-pointer-types" pip install --no-cache-dir --no-binary lxml,xmlsec "lxml==5.2.1" "xmlsec==1.3.14" \
    && pip install --no-cache-dir "Django==4.2.16" "python3-saml==1.16.0" "social-auth-app-django==5.4.2" "Flask==3.0.3" \
    && pip install --no-cache-dir "social-auth-core==${SAC_VERSION}"
WORKDIR /app
# throwaway SP + IdP key/cert generated at build time (public test material only)
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /app/sp.key -out /app/sp.crt -days 2 -subj "/CN=sp" >/dev/null 2>&1 \
 && openssl req -x509 -newkey rsa:2048 -nodes -keyout /app/idp.key -out /app/idp.crt -days 2 -subj "/CN=idp" >/dev/null 2>&1
COPY manage.py settings.py urls.py app_views.py idp.py /app/
ENV DJANGO_SETTINGS_MODULE=settings
CMD ["sh","-c","python manage.py migrate --noinput >/tmp/migrate.log 2>&1 && python manage.py runserver 0.0.0.0:9970 --noreload"]
