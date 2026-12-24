FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl libssl-dev zlib1g-dev
WORKDIR /src
RUN curl -fsSLo openssh.tar.gz https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p2.tar.gz \
    && echo '9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b  openssh.tar.gz' | sha256sum -c - \
    && tar -xf openssh.tar.gz --strip-components=1 \
    && ./configure --prefix=/usr --sysconfdir=/etc/ssh --with-privsep-path=/run/sshd \
    && make -j2 ssh ssh-keygen sshd sshd-session sshd-auth

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl libssl3 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /run/sshd --shell /usr/sbin/nologin sshd \
    && useradd --create-home --shell /bin/sh --password '*' guest
COPY --from=build /src/ssh /src/ssh-keygen /usr/bin/
COPY --from=build /src/sshd /usr/sbin/
COPY --from=build /src/sshd-session /src/sshd-auth /usr/libexec/
COPY sshd_config /etc/ssh/sshd_config
COPY --chmod=755 seed-keys entrypoint tunnel /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/entrypoint"]
