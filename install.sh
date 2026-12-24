#!/bin/sh
set -eu

REPO="loutab4k/tracevault"
BASE_URL="https://github.com/$REPO"
tmpdir=""
stage=""

fail() {
	printf 'tracevault install: %s\n' "$1" >&2
	exit 1
}

cleanup() {
	rc=$?
	if [ -n "$stage" ]; then
		rm -f "$stage"
	fi
	if [ -n "$tmpdir" ]; then
		rm -rf "$tmpdir"
	fi
	exit "$rc"
}

trap 'cleanup' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM

is_single_line_safe() {
	printf '%sX' "$1" | LC_ALL=C awk '
		BEGIN { ok = 1; lines = 0 }
		{
			lines++
			if ($0 ~ /[[:cntrl:]]/) ok = 0
		}
		END {
			if (lines != 1 || !ok) exit 1
		}
	'
}

validate_tag() {
	candidate="$1"
	[ -n "$candidate" ] || fail "release tag is empty"
	[ "${#candidate}" -le 64 ] || fail "release tag exceeds 64 characters"
	case "$candidate" in
	*..*) fail "release tag must not contain '..'" ;;
	esac
	printf '%sX' "$candidate" | LC_ALL=C awk '
		BEGIN { lines = 0; ok = 0 }
		{
			lines++
			if (lines == 1 && $0 ~ /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?X$/) {
				ok = 1
			}
		}
		END {
			if (lines != 1 || !ok) exit 1
		}
	' || fail "invalid release tag format"
}

validate_install_dir() {
	raw="$1"
	[ -n "$raw" ] || fail "install directory is empty"
	is_single_line_safe "$raw" || fail "install directory contains control characters or newlines"
	case "$raw" in
	/*) ;;
	*) fail "install directory must be an absolute path" ;;
	esac
	case "/$raw/" in
	*/./* | */../*) fail "install directory must not contain '.' or '..' segments" ;;
	esac
	dir="$raw"
	while [ "$dir" != "/" ]; do
		case "$dir" in
		*/) dir="${dir%/}" ;;
		*) break ;;
		esac
	done
	[ "$dir" != "/" ] || fail "install directory must not be '/'"
	if [ -L "$dir" ]; then
		fail "install directory must not be a symlink"
	fi
	if [ -e "$dir" ] && [ ! -d "$dir" ]; then
		fail "install directory path exists and is not a directory"
	fi
	if [ ! -e "$dir" ]; then
		mkdir -p "$dir" || fail "failed to create install directory"
	fi
	if [ -L "$dir" ] || [ ! -d "$dir" ]; then
		fail "install directory must be a real directory"
	fi
	command -v find >/dev/null 2>&1 || fail "find is required"
	world_writable=$(find "$dir" -prune -perm -0002) || fail "failed to inspect install directory permissions"
	if [ -n "$world_writable" ]; then
		fail "install directory must not be world-writable"
	fi
	printf '%s' "$dir"
}

detect_target() {
	os=$(uname -s)
	arch=$(uname -m)
	libc="${TRACEVAULT_LIBC:-}"
	case "$libc" in
	"" | gnu | musl) ;;
	*) fail "TRACEVAULT_LIBC must be empty, 'gnu', or 'musl'" ;;
	esac
	case "$os:$arch" in
	Darwin:arm64)
		[ "$libc" != "musl" ] || fail "musl is not supported on macOS"
		printf 'aarch64-apple-darwin'
		;;
	Darwin:x86_64)
		[ "$libc" != "musl" ] || fail "musl is not supported on macOS"
		printf 'x86_64-apple-darwin'
		;;
	Linux:aarch64 | Linux:arm64)
		[ "$libc" != "musl" ] || fail "musl builds are published for Linux x86_64 only"
		printf 'aarch64-unknown-linux-gnu'
		;;
	Linux:x86_64 | Linux:amd64)
		if [ "$libc" = "musl" ]; then
			printf 'x86_64-unknown-linux-musl'
		elif [ -z "$libc" ] && { [ -f /etc/alpine-release ] || (ldd --version 2>&1 || true) | LC_ALL=C grep -qi musl; }; then
			printf 'x86_64-unknown-linux-musl'
		else
			printf 'x86_64-unknown-linux-gnu'
		fi
		;;
	*)
		fail "unsupported platform: $os $arch"
		;;
	esac
}

compute_sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum <"$1" | LC_ALL=C awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 <"$1" | LC_ALL=C awk '{print $1}'
	else
		fail "sha256sum or shasum is required to verify download integrity"
	fi
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v tar >/dev/null 2>&1 || fail "tar is required"
command -v awk >/dev/null 2>&1 || fail "awk is required"

verify_attestation="${TRACEVAULT_VERIFY_ATTESTATION:-0}"
case "$verify_attestation" in
0 | 1) ;;
*) fail "TRACEVAULT_VERIFY_ATTESTATION must be '0' or '1'" ;;
esac

if [ -n "${TRACEVAULT_INSTALL_DIR:-}" ]; then
	raw_install_dir="$TRACEVAULT_INSTALL_DIR"
else
	case "${HOME:-}" in
	/*) raw_install_dir="$HOME/.local/bin" ;;
	*) fail "HOME must be set to an absolute path when TRACEVAULT_INSTALL_DIR is unset" ;;
	esac
fi

install_dir=$(validate_install_dir "$raw_install_dir")
dest="$install_dir/tracevault"
if [ -L "$dest" ] || [ -d "$dest" ]; then
	fail "destination path must not be a symlink or directory"
fi

target=$(detect_target)

if [ -n "${TRACEVAULT_VERSION:-}" ]; then
	tag="$TRACEVAULT_VERSION"
	validate_tag "$tag"
else
	latest_url=$(curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 \
		-fsSLI -o /dev/null -w '%{url_effective}' "$BASE_URL/releases/latest") ||
		fail "failed to resolve latest release tag"
	prefix="$BASE_URL/releases/tag/"
	case "$latest_url" in
	"$prefix"*) tag="${latest_url#"$prefix"}" ;;
	*) fail "unexpected latest release redirect URL" ;;
	esac
	validate_tag "$tag"
fi

archive="tracevault-${tag}-${target}.tar.gz"
download_base="$BASE_URL/releases/download/$tag"

umask 077
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/tracevault-install.XXXXXX") || fail "failed to create temp directory"
archive_path="$tmpdir/$archive"
sums_path="$tmpdir/SHA256SUMS.txt"

curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 \
	-fsSL "$download_base/$archive" -o "$archive_path" || fail "failed to download $archive"
curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 \
	-fsSL "$download_base/SHA256SUMS.txt" -o "$sums_path" || fail "failed to download SHA256SUMS.txt"

expected=$(LC_ALL=C awk -v f="$archive" '
    {
        sub(/\r$/, "")
        if (index($0, "  ") == 65 && substr($0, 67) == f) {
            h = substr($0, 1, 64)
            if (length(h) == 64 && h ~ /^[0-9a-f]+$/) {
                found = h
                count++
            } else {
                bad = 1
            }
        }
    }
    END {
        if (bad || count != 1) exit 1
        print found
    }
' "$sums_path") || fail "checksum entry missing, invalid, or duplicated for $archive"

actual=$(compute_sha256 "$archive_path")
[ "$actual" = "$expected" ] || fail "SHA-256 checksum mismatch for $archive"

if [ "$verify_attestation" = "1" ]; then
	command -v gh >/dev/null 2>&1 || fail "TRACEVAULT_VERIFY_ATTESTATION=1 requires gh CLI"
	gh attestation verify "$archive_path" \
		--repo "$REPO" \
		--signer-workflow "$REPO/.github/workflows/release.yml" ||
		fail "GitHub build-provenance attestation verification failed"
fi

names_path="$tmpdir/tar-names.txt"
list_path="$tmpdir/tar-list.txt"
LC_ALL=C tar -tzf "$archive_path" >"$names_path" || fail "failed to list archive members"
LC_ALL=C awk '
	{
		if ($0 == "tracevault") {
			bins++
		} else if ($0 == "LICENSE") {
			licenses++
		} else {
			bad = 1
		}
	}
	END {
		if (bad || bins != 1 || licenses > 1) exit 1
	}
' "$names_path" || fail "archive contains unexpected or duplicate members"

LC_ALL=C tar -tvzf "$archive_path" >"$list_path" || fail "failed to inspect archive entries"
LC_ALL=C awk '
	{
		if (substr($1, 1, 1) != "-") bad = 1
		lines++
	}
	END {
		if (bad || lines < 1) exit 1
	}
' "$list_path" || fail "archive contains non-regular entries"

stage=$(mktemp "$install_dir/.tracevault.tmp.XXXXXX") || fail "failed to create staging file in $install_dir"
tar -xzOf "$archive_path" tracevault >"$stage" || fail "failed to extract tracevault binary"
if [ ! -f "$stage" ] || [ -L "$stage" ] || [ ! -s "$stage" ]; then
	fail "extracted binary is missing, empty, or not a regular file"
fi
chmod 0755 "$stage" || fail "failed to set executable mode on staged binary"

ver=$("$stage" --version) || fail "staged binary failed to execute --version"
expected_ver="tracevault ${tag#v}"
[ "$ver" = "$expected_ver" ] || fail "binary version mismatch (expected '$expected_ver')"

if [ -L "$dest" ] || [ -d "$dest" ]; then
	fail "destination path changed to a symlink or directory"
fi
mv -f "$stage" "$dest" || fail "failed to move binary into $dest"
stage=""

printf 'Installed %s to %s\n' "$ver" "$dest"
if [ "$verify_attestation" != "1" ]; then
	printf 'Tip: set TRACEVAULT_VERIFY_ATTESTATION=1 (requires gh) to also verify build provenance.\n'
fi
case ":$PATH:" in
*:"$install_dir":*) ;;
*) printf 'Add %s to PATH to run tracevault directly.\n' "$install_dir" ;;
esac
