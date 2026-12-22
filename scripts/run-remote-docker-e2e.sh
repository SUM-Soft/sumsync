#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose_file="scripts/docker-remote/docker-compose.yml"
project_name="sumsync-remote-e2e"

cd "${repo_root}"

cleanup() {
  local rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    echo "==> Test run failed (exit ${rc}); dumping container logs before teardown..."
    docker compose -p "${project_name}" -f "${compose_file}" logs --tail=100 || true
  fi
  echo "==> Tearing down Docker remote test stack..."
  docker compose -p "${project_name}" -f "${compose_file}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Starting containerized OpenSSH SFTP, WebDAV, S3 (VersityGW), and Samba SMB2/3 servers..."
docker compose -p "${project_name}" -f "${compose_file}" up -d --build --wait

# Prevent Git Bash on Windows from rewriting POSIX remote paths (e.g. /data/root) into C:/Program Files/Git/...
export MSYS2_ENV_CONV_EXCL="${MSYS2_ENV_CONV_EXCL:-SUMSYNC_OPENSSH_ROOT;SUMSYNC_OPENSSH_BARRIER_ROOT;SUMSYNC_SAMBA_BARRIER_ROOT}"

export SUMSYNC_OPENSSH_HOST="127.0.0.1"
export SUMSYNC_OPENSSH_PORT="2222"
export SUMSYNC_OPENSSH_USER="syncuser"
export SUMSYNC_OPENSSH_PASSWORD="SumSyncSftpTestPass1!"
export SUMSYNC_OPENSSH_ROOT="/data/root"
export SUMSYNC_OPENSSH_BARRIER_ROOT="/data/barrier"

export SUMSYNC_WEBDAV_URL="http://127.0.0.1:8088/dav"
export SUMSYNC_WEBDAV_AUTH_URL="http://127.0.0.1:8088/dav-auth"
export SUMSYNC_WEBDAV_USER="syncuser"
export SUMSYNC_WEBDAV_PASSWORD="SumSyncDavTestPass1!"
export SUMSYNC_WEBDAV_BARRIER_URL="http://127.0.0.1:8088/dav-barrier"

export SUMSYNC_TEST_S3_ENDPOINT="http://127.0.0.1:9000"
export SUMSYNC_TEST_S3_BUCKET="sumsync"
export SUMSYNC_TEST_S3_REGION="us-east-1"
export SUMSYNC_TEST_S3_ACCESS_KEY_ID="sumsyncs3"
export SUMSYNC_TEST_S3_SECRET_ACCESS_KEY="SumSyncS3TestPass1!"
export SUMSYNC_TEST_S3_PATH_STYLE="true"

export SUMSYNC_SAMBA_HOST="127.0.0.1"
export SUMSYNC_SAMBA_PORT="4450"
export SUMSYNC_SAMBA_SHARE="cs"
export SUMSYNC_SAMBA_CI_SHARE="ci"
export SUMSYNC_SAMBA_ENC_SHARE="enc"
export SUMSYNC_SAMBA_USER="syncuser"
export SUMSYNC_SAMBA_PASSWORD="SumSyncSmbTestPass1!"
export SUMSYNC_SAMBA_EXPECT_CASE_SENSITIVE="true"
export SUMSYNC_SAMBA_BARRIER_ROOT="barrier"

echo "==> [1/7] sumsync-remote: OpenSSH SFTP integration"
cargo test --locked -p sumsync-remote --test openssh_integration -- --ignored --nocapture

echo "==> [2/7] sumsync-remote: WebDAV integration"
cargo test --locked -p sumsync-remote --test webdav_endpoint -- --ignored --nocapture

echo "==> [3/7] sumsync-remote: S3 (VersityGW) integration"
cargo test --locked -p sumsync-remote --test s3_endpoint -- --ignored --nocapture

echo "==> [4/7] sumsync-remote: Samba SMB2/3 integration"
cargo test --locked -p sumsync-remote --test samba_integration -- --ignored --nocapture

echo "==> [5/7] sumsync-runner: Local <-> OpenSSH SFTP sync E2E"
cargo test --locked -p sumsync-runner --test step_8b_sftp_e2e -- --ignored --nocapture

echo "==> [6/7] sumsync-runner: Cross-protocol E2E & I1-I12 invariants"
cargo test --locked -p sumsync-runner --test remote_cross_protocol_e2e -- --ignored --nocapture

echo "==> [7/7] sumsync-cli: End-to-end CLI remote workflows (headless vault)"
cargo test --locked -p sumsync-cli --test remote_cli_e2e -- --ignored --nocapture

echo "All containerized remote integration & cross-protocol E2E suites passed."
