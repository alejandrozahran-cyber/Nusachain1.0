FROM golang:1.21-alpine AS build

RUN apk add --no-cache git

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -o /usr/local/bin/nusa-go ./cmd/nusa

FROM alpine:3.19

RUN apk add --no-cache ca-certificates wget \
    && addgroup -S nusa \
    && adduser -S -G nusa nusa

COPY --from=build /usr/local/bin/nusa-go /usr/local/bin/nusa-go

USER nusa

EXPOSE 8081

CMD ["nusa-go"]
