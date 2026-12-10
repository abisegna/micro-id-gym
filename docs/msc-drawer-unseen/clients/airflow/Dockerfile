# Airflow 3.1 with the Keycloak auth manager at a given provider release (0.6.0 affected, 0.7.0 fixed by GHSA-5w6h-pjw6-wvc6).
ARG AIRFLOW=3.1.3
FROM apache/airflow:${AIRFLOW}-python3.12
ARG PROVIDER
RUN pip install --no-cache-dir "apache-airflow==${AIRFLOW_VERSION}" "apache-airflow-providers-keycloak==${PROVIDER}"
