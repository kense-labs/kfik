#!/usr/bin/env bash

set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
fixture_root=$(mktemp -d "${TMPDIR:-/tmp}/kfik-installer-test.XXXXXX")
server_pid=""

cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$fixture_root"
}
trap cleanup EXIT

version="9.8.7-test"
binary_version="kfik ${version} 1234567890abcdef1234567890abcdef12345678"
case "$(uname -m)" in
  x86_64 | amd64) platform="linux-x86_64-musl" ;;
  aarch64 | arm64) platform="linux-arm64-musl" ;;
  *) echo "unsupported test architecture" >&2; exit 1 ;;
esac
archive="kfik-${version}-${platform}.tar.gz"
release_dir="$fixture_root/download/v${version}"
install_dir="$fixture_root/install"
port_file="$fixture_root/port"
mkdir -p "$release_dir" "$fixture_root/archive"
printf '{"tag_name":"v%s"}\n' "$version" > "$fixture_root/latest.json"

cat > "$fixture_root/archive/kfik" <<EOF
#!/bin/sh
printf '%s\n' '${binary_version}'
EOF
chmod 755 "$fixture_root/archive/kfik"
tar -czf "$release_dir/$archive" -C "$fixture_root/archive" kfik

if command -v sha256sum >/dev/null 2>&1; then
  archive_sha=$(sha256sum "$release_dir/$archive" | awk '{print $1}')
else
  archive_sha=$(shasum -a 256 "$release_dir/$archive" | awk '{print $1}')
fi
printf '%s  %s\n' "$archive_sha" "$archive" > "$release_dir/$archive.sha256"

python3 - "$fixture_root" "$port_file" <<'PY' &
import functools
import http.server
import pathlib
import sys


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass


handler = functools.partial(QuietHandler, directory=sys.argv[1])
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
pathlib.Path(sys.argv[2]).write_text(str(server.server_port), encoding="utf-8")
server.serve_forever()
PY
server_pid=$!

for _attempt in {1..50}; do
  [[ -s "$port_file" ]] && break
  sleep 0.1
done
[[ -s "$port_file" ]] || { echo "test server did not start" >&2; exit 1; }
port=$(<"$port_file")
releases_url="http://127.0.0.1:${port}/download"

installer_output=$(KFIK_RELEASES_URL="$releases_url" \
  KFIK_ALLOW_INSECURE=1 \
  env -u KFIK_PLATFORM -u KGATEWAY_PLATFORM sh "$repository_root/install.sh" \
    --version "$version" \
    --install-dir "$install_dir" \
    --no-modify-path)

grep -F "verified SHA-256" <<<"$installer_output" >/dev/null
grep -F "installed kfik ${version}" <<<"$installer_output" >/dev/null
[[ -x "$install_dir/kfik" ]]
[[ "$("$install_dir/kfik" --version)" == "$binary_version" ]]

latest_install_dir="$fixture_root/install-latest"
KFIK_RELEASES_URL="$releases_url" \
  KFIK_LATEST_API_URL="http://127.0.0.1:${port}/latest.json" \
  KFIK_PLATFORM="$platform" \
  KFIK_ALLOW_INSECURE=1 \
  sh "$repository_root/install.sh" \
    --install-dir "$latest_install_dir" \
    --no-modify-path >/dev/null
[[ "$("$latest_install_dir/kfik" --version)" == "$binary_version" ]]

installed_sha_before=$(if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$install_dir/kfik" | awk '{print $1}'
else
  shasum -a 256 "$install_dir/kfik" | awk '{print $1}'
fi)
printf '%064d  %s\n' 0 "$archive" > "$release_dir/$archive.sha256"

if KFIK_RELEASES_URL="$releases_url" \
  KFIK_PLATFORM="$platform" \
  KFIK_ALLOW_INSECURE=1 \
  sh "$repository_root/install.sh" \
    --version "$version" \
    --install-dir "$install_dir" \
    --no-modify-path >/dev/null 2>&1; then
  echo "installer accepted a damaged checksum" >&2
  exit 1
fi

installed_sha_after=$(if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$install_dir/kfik" | awk '{print $1}'
else
  shasum -a 256 "$install_dir/kfik" | awk '{print $1}'
fi)
[[ "$installed_sha_before" == "$installed_sha_after" ]]

for unsupported_platform in darwin-arm64 windows-x86_64 plan9-mips; do
  if output=$(KFIK_PLATFORM="$unsupported_platform" sh "$repository_root/install.sh" \
    --version "$version" --install-dir "$install_dir" --no-modify-path 2>&1); then
    echo "installer accepted unsupported platform $unsupported_platform" >&2
    exit 1
  fi
  grep -F "unsupported release platform: $unsupported_platform" <<<"$output" >/dev/null
done

mkdir "$fixture_root/non-linux"
printf '#!/bin/sh\nprintf "Darwin\\n"\n' > "$fixture_root/non-linux/uname"
chmod +x "$fixture_root/non-linux/uname"
if output=$(PATH="$fixture_root/non-linux:$PATH" KFIK_PLATFORM="$platform" sh "$repository_root/install.sh" \
  --version "$version" --install-dir "$install_dir" --no-modify-path 2>&1); then
  echo "installer accepted a non-Linux host" >&2
  exit 1
fi
grep -F "unsupported operating system: Darwin" <<<"$output" >/dev/null

sh "$repository_root/install.sh" --help | grep -F -- "--install-dir" >/dev/null

legacy_version="9.8.6-test"
legacy_archive="kgateway-${legacy_version}-${platform}.tar.gz"
legacy_dir="$fixture_root/download/v${legacy_version}"
legacy_install_dir="$fixture_root/install-legacy"
mkdir "$legacy_dir"
printf '#!/bin/sh\nprintf "%%s\\n" "kgateway %s"\n' "$legacy_version" > "$fixture_root/archive/kgateway"
chmod 755 "$fixture_root/archive/kgateway"
tar -czf "$legacy_dir/$legacy_archive" -C "$fixture_root/archive" kgateway
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$legacy_dir" && sha256sum "$legacy_archive" > "$legacy_archive.sha256")
else
  (cd "$legacy_dir" && shasum -a 256 "$legacy_archive" > "$legacy_archive.sha256")
fi
legacy_output=$(KGATEWAY_RELEASES_URL="$releases_url" KGATEWAY_PLATFORM="$platform" KGATEWAY_ALLOW_INSECURE=1 \
  sh "$repository_root/install.sh" --version "$legacy_version" --install-dir "$legacy_install_dir" --no-modify-path)
grep -F "verified SHA-256" <<<"$legacy_output" >/dev/null
[[ "$("$legacy_install_dir/kfik" --version)" == "kgateway $legacy_version" ]]

echo "Linux installer tests passed."
