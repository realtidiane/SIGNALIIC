FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:stable-alpine
USER root
RUN apk add --no-cache openssl && mkdir -p /etc/nginx/certs && chown 101 /etc/nginx/certs
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --chmod=755 gencert.sh /docker-entrypoint.d/40-gencert.sh
COPY --from=build /app/dist /usr/share/nginx/html
USER 101
EXPOSE 8080 8443
