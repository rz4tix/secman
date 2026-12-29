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

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

# Add custom CA certificates (e.g. for internal LLM providers)
COPY certs/*.crt /usr/local/share/ca-certificates/
RUN update-ca-certificates

COPY --from=builder /app/secman .

EXPOSE 8080

ENTRYPOINT ["./secman"]
