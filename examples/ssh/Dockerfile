FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl libssl-dev zlib1g-dev
WORKDIR /src
RUN curl -fsSLo openssh.tar.gz https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p2.tar.gz \
    && echo '9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b  openssh.tar.gz' | sha256sum -c - \
    && tar -xf openssh.tar.gz --strip-components=1 \
    && ./configure --prefix=/usr --sysconfdir=/etc/ssh --with-privsep-path=/run/sshd \
    && make -j2 ssh-keygen sshd sshd-session sshd-auth

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends socat procps libssl3 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /run/sshd --shell /usr/sbin/nologin sshd \
    && useradd --create-home --shell /bin/sh --password '*' guest
COPY --from=build /src/ssh-keygen /usr/bin/
COPY --from=build /src/sshd /usr/sbin/
COPY --from=build /src/sshd-session /src/sshd-auth /usr/libexec/
COPY sshd_config /etc/ssh/sshd_config
COPY --chmod=755 seed-keys entrypoint upgrade /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/entrypoint"]
