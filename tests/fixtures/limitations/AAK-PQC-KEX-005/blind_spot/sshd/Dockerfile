FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \
 && rm -r -f /var/lib/apt/lists/*
# The same classical-only list, written into sshd_config at build time: AAK reads no Dockerfile for it.
RUN echo "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256" >> /etc/ssh/sshd_config
EXPOSE 2222
CMD ["/usr/sbin/sshd", "-D", "-p", "2222"]
