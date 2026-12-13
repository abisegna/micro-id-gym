FROM python:3.7-slim
ARG SAML_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends xmlsec1 libxmlsec1-openssl openssl && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --only-binary :all: lxml cryptography && pip install --no-cache-dir "pysaml2==${SAML_VERSION}" "Flask==2.2.5" "Werkzeug==2.2.3"
WORKDIR /app
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /app/sp.key -out /app/sp.crt -days 2 -subj "/CN=sp" >/dev/null 2>&1
COPY app.py idp.py idp_meta.xml sp_meta.xml idp.crt idp.key /app/
CMD ["python","app.py"]
