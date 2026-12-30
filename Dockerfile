# Build stage
FROM golang:1.27-alpine AS builder

RUN apk add --no-cache git ca-certificates gcc musl-dev sqlite-dev

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=1 GOOS=linux go build -a -o secman ./cmd/secman

# Runtime stage
FROM alpine:3.24

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -S -D -H -u 10001 secman

WORKDIR /app

# Add custom CA certificates (e.g. for internal LLM providers). Only *.crt files
# in certs/ are used, and there may be none.
COPY certs/ /usr/local/share/ca-certificates/
RUN update-ca-certificates

COPY --from=builder /app/secman .

# A new volume mounted here takes this ownership.
RUN mkdir data && chown 10001 data

USER 10001

EXPOSE 8080

ENTRYPOINT ["./secman"]
