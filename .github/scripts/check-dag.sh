#!/usr/bin/env bash
set -euo pipefail

check_pure_crate() {
  local crate="$1"
  local src_dir="crates/${crate}/src"
  if [[ ! -d "${src_dir}" ]]; then
    echo "Skipping ${crate} (not yet present in workspace)"
    return 0
  fi

  echo "Checking dependency tree for ${crate}..."
  local tree
  tree="$(cargo tree -p "${crate}" --edges normal --locked --prefix none | tr -d '\r')"
  echo "${tree}"

  if echo "${tree}" | grep -E '^(tokio|rusqlite|reqwest|russh|opendal|mio|hyper|async-std|smb2|smb) v'; then
    echo "::error::DAG violation: ${crate} must NOT depend on async/I/O/storage/network crates!"
    exit 1
  fi

  echo "Checking source files in ${src_dir} for forbidden std I/O APIs..."
  local violations=""
  while IFS= read -r -d '' file; do
    local matches
    matches="$(sed 's/^[[:space:]]*\/\/.*//' "${file}" | grep -nE '(^|[^A-Za-z0-9_])(std::(fs|net|process|os::unix::net)|File::(open|create))([^A-Za-z0-9_]|$)' || true)"
    if [[ -n "${matches}" ]]; then
      violations+="${file}:${matches}"$'\n'
    fi
  done < <(find "${src_dir}" -type f -name '*.rs' -print0)

  if [[ -n "${violations}" ]]; then
    echo "${violations}"
    echo "::error::Purity violation: ${crate} must NOT perform filesystem, network, or process I/O!"
    exit 1
  fi
}

check_direct_allowlist() {
  local crate="$1"
  local allowed_regex="$2"
  local description="$3"

  if [[ ! -f "crates/${crate}/Cargo.toml" ]]; then
    echo "Skipping ${crate} direct-dep check (not yet present in workspace)"
    return 0
  fi

  echo "Checking direct dependencies of ${crate}..."
  local direct_deps
  direct_deps="$(cargo tree -p "${crate}" --depth 1 --edges normal --locked --prefix none | tr -d '\r' | tail -n +2)"
  echo "${direct_deps}"

  if echo "${direct_deps}" | grep -vE "^([[:space:]]*|(${allowed_regex}) v)"; then
    echo "::error::DAG violation: ${crate} may depend ONLY on ${description}!"
    exit 1
  fi
}

check_no_state_dep() {
  local crate="$1"
  local required="${2:-false}"
  if [[ ! -f "crates/${crate}/Cargo.toml" ]]; then
    if [[ "${required}" == "true" ]]; then
      echo "::error::Expected workspace crate crates/${crate}/Cargo.toml is missing!"
      exit 1
    fi
    echo "Skipping ${crate} state-isolation check (not yet present in workspace)"
    return 0
  fi

  echo "Checking ${crate} does not depend on sumsync-state (normal/build/dev edges)..."
  local tree
  tree="$(cargo tree -p "${crate}" --edges normal,build,dev --locked --prefix none | tr -d '\r')"
  if echo "${tree}" | grep -E '^sumsync-state v'; then
    echo "::error::DAG violation: ${crate} must NOT depend on sumsync-state!"
    exit 1
  fi
}

check_workspace_dep_allowlist() {
  local crate="$1"
  local allowed_regex="$2"
  local description="$3"

  echo "Checking internal workspace dependencies of ${crate} (normal/build/dev edges)..."
  local ws_deps
  ws_deps="$(cargo tree -p "${crate}" --edges normal,build,dev --locked --prefix none | tr -d '\r' | grep -E '^sumsync-' || true)"
  echo "${ws_deps}"

  if echo "${ws_deps}" | grep -vE "^((${allowed_regex}) v)"; then
    echo "::error::DAG violation: ${crate} workspace dependencies must be limited to ${description}!"
    exit 1
  fi
}

check_pure_rust_tls() {
  local crate="$1"

  echo "Checking ${crate} uses pure-Rust TLS (no openssl-sys / native-tls)..."
  local tree
  tree="$(cargo tree -p "${crate}" --edges normal,build,dev --locked --prefix none | tr -d '\r')"
  if echo "${tree}" | grep -E '^(openssl-sys|native-tls|tokio-native-tls|hyper-tls) v'; then
    echo "::error::TLS violation: ${crate} must use pure-Rust rustls (not OpenSSL / native-tls)!"
    exit 1
  fi
}

check_no_banned_c_deps() {
  local crate="$1"

  echo "Checking ${crate} has zero C/OpenSSL crypto dependencies (aws-lc-sys / libssh2-sys / pavao)..."
  local tree
  tree="$(cargo tree -p "${crate}" --edges normal,build,dev --locked --prefix none | tr -d '\r')"
  if echo "${tree}" | grep -E '^(aws-lc-sys|libssh2-sys|pavao) v'; then
    echo "::error::Dependency violation: ${crate} must have zero aws-lc-sys / libssh2-sys / pavao (libsmbclient) C dependencies!"
    exit 1
  fi
}

check_pure_crate "sumsync-model"
check_pure_crate "sumsync-engine"

check_direct_allowlist \
  "sumsync-model" \
  "globset|icu_casemap|serde|thiserror|unicode-normalization" \
  "globset, icu_casemap, serde, thiserror, and unicode-normalization"

check_direct_allowlist \
  "sumsync-engine" \
  "sumsync-model" \
  "sumsync-model"

check_no_state_dep "sumsync-storage" "true"
check_no_state_dep "sumsync-onedrive" "true"
check_no_state_dep "sumsync-remote" "true"

check_workspace_dep_allowlist \
  "sumsync-onedrive" \
  "sumsync-onedrive|sumsync-model|sumsync-storage" \
  "sumsync-model and sumsync-storage (never sumsync-state)"

check_workspace_dep_allowlist \
  "sumsync-remote" \
  "sumsync-remote|sumsync-model|sumsync-storage" \
  "sumsync-model and sumsync-storage (never sumsync-state, sumsync-engine, sumsync-runner, or sumsync-onedrive)"

check_pure_rust_tls "sumsync-onedrive"
check_pure_rust_tls "sumsync-remote"
check_no_banned_c_deps "sumsync-remote"

echo "Strict DAG and zero-I/O purity checks passed."
