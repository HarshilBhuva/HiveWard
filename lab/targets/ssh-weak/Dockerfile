# LAB-ONLY INTENTIONALLY VULNERABLE
# Do NOT expose this container outside an internal Docker network.
FROM alpine:3.21

LABEL hiveward.managed="true" \
      hiveward.component="target-ssh" \
      hiveward.warning="lab-only-intentionally-vulnerable"

RUN apk add --no-cache openssh-server openssh-client bash \
    && mkdir -p /var/run/sshd /var/log /home/labops/.ssh /run/hiveward-keys \
    && adduser -D -s /bin/bash labops \
    && echo "root:LabOnlyRootPass!" | chpasswd \
    && echo "labops:LabOnlyUserPass!" | chpasswd \
    && sed -i 's/^labops:!/labops:*/' /etc/shadow \
    && chown -R labops:labops /home/labops \
    && chmod 755 /home/labops \
    && chmod 700 /home/labops/.ssh \
    && ssh-keygen -A

# Intentionally weak sshd_config for Phase 1-3 hardening verification.
RUN cat <<'EOF' > /etc/ssh/sshd_config
Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
MaxAuthTries 10
MaxStartups 30:50:100
PerSourcePenalties no
LoginGraceTime 30
SyslogFacility AUTH
LogLevel VERBOSE
ChallengeResponseAuthentication no
UseDNS no
Subsystem sftp /usr/libexec/sftp-server
EOF

# Entrypoint prepares an ephemeral lab-only keypair in the shared internal volume
# (so no private key is ever committed to git) and tees sshd logs to stdout + /var/log/auth.log.
RUN cat <<'EOF' > /usr/local/bin/entrypoint.sh
#!/usr/bin/env bash
set -euo pipefail

KEY_DIR="/run/hiveward-keys"
[[ -d "${KEY_DIR}" ]] || mkdir -p "${KEY_DIR}"
mkdir -p /home/labops/.ssh /var/log
touch /var/log/auth.log

if [[ ! -s "${KEY_DIR}/labops_ed25519" ]]; then
  rm -f "${KEY_DIR}/labops_ed25519" "${KEY_DIR}/labops_ed25519.pub"
  ssh-keygen -q -t ed25519 -N "" -C "labops@hiveward-lab" -f "${KEY_DIR}/labops_ed25519"
fi
cp "${KEY_DIR}/labops_ed25519.pub" /home/labops/.ssh/authorized_keys
chown -R labops:labops /home/labops
chmod 755 /home/labops
chmod 700 /home/labops/.ssh
chmod 600 /home/labops/.ssh/authorized_keys
# Readable inside the shared read-only volume; redteam-runner copies to /tmp with 0600.
if [[ -w "${KEY_DIR}/labops_ed25519" ]]; then
  chmod 644 "${KEY_DIR}/labops_ed25519"
fi

exec /usr/sbin/sshd -D -e 2>&1 | tee -a /var/log/auth.log
EOF
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 22

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 \
    CMD nc -z 127.0.0.1 22 || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
