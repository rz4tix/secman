FROM nginx:1.31-alpine

RUN apk add --no-cache openssl

# Runs before nginx starts.
COPY --chmod=755 selfsigned-cert.sh /docker-entrypoint.d/40-selfsigned-cert.sh
