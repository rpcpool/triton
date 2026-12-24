FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server curl \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd --create-home --shell /bin/sh --password '*' guest
COPY sshd_config /etc/ssh/sshd_config
COPY --chmod=755 seed-keys entrypoint tunnel /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/entrypoint"]
