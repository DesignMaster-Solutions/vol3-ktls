# Guest userland (x86_64), built with --platform linux/amd64 and exported as an initramfs.
# The kernel modules (tls.ko, inet_diag, tcp_diag) are added by the builder from the Debian kernel package.
FROM alpine:3.20 AS build
RUN apk add --no-cache build-base linux-headers
COPY ktls_demo.c /src/
RUN gcc -O1 -static -Wall -Wextra -Werror -o /src/ktls_demo /src/ktls_demo.c

FROM alpine:3.20
RUN apk add --no-cache kmod iproute2-ss tcpdump util-linux-misc
COPY --from=build /src/ktls_demo /usr/local/bin/ktls_demo
COPY ns-run /usr/local/bin/ns-run
COPY init /init
