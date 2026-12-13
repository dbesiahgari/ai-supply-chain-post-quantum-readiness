# Local TLS lab image: OpenSSL 3.5 servers and clients used only on 127.0.0.1.
FROM alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache openssl=3.5.10-r0 python3=3.12.16-r0 gnutls-utils=3.8.14-r0 gnupg=2.4.9-r0
RUN mkdir /lab && cd /lab && \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
      -subj "/CN=localhost" -keyout ecdsa.key -out ecdsa.crt && \
    openssl req -x509 -newkey mldsa65 -nodes -days 30 \
      -subj "/CN=localhost" -keyout mldsa.key -out mldsa.crt
WORKDIR /lab
