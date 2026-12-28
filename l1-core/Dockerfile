FROM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ENV GOTOOLCHAIN=local

RUN apk add --no-cache git

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -mod=readonly -o /usr/local/bin/nusa-go ./cmd/nusa

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache ca-certificates wget \
    && addgroup -S nusa \
    && adduser -S -G nusa nusa

COPY --from=build /usr/local/bin/nusa-go /usr/local/bin/nusa-go

USER nusa

EXPOSE 8081

CMD ["nusa-go"]
