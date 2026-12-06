FROM node:20-slim
ARG BA_VERSION
WORKDIR /app
RUN npm init -y >/dev/null 2>&1 && npm pkg set type=module >/dev/null 2>&1 && npm install better-auth@${BA_VERSION} >/dev/null 2>&1
COPY app.mjs /app/app.mjs
CMD ["node", "app.mjs"]
