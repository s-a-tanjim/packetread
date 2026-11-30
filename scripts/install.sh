#!/bin/sh
# Install the latest Packetread release into /usr/local/bin on Linux or macOS.
set -eu

downloads=https://github.com/s-a-tanjim/packetread/releases/latest/download
os="$(uname -s)"
arch="$(uname -m)"
# A shell running under Rosetta reports x86_64 on an Apple silicon Mac.
if [ "$os-$arch" = Darwin-x86_64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then
  arch=arm64
fi
case "$os-$arch" in
  Linux-x86_64) suffix=x86_64-unknown-linux-gnu.tar.gz ;;
  Linux-aarch64 | Linux-arm64) suffix=aarch64-unknown-linux-gnu.tar.gz ;;
  Darwin-x86_64) suffix=x86_64-apple-darwin.pkg ;;
  Darwin-arm64) suffix=aarch64-apple-darwin.pkg ;;
  *) echo "No prebuilt Packetread for $os $arch; build from source instead." >&2; exit 1 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"

curl -fsSL "$downloads/SHA256SUMS" -o SHA256SUMS
entry="$(awk -v suffix="-$suffix" '
  NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ &&
      $2 ~ /^packetread-[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*$/ &&
      substr($2, length($2) - length(suffix) + 1) == suffix { print tolower($1), $2; count++ }
  END { if (count != 1) exit 1 }
' SHA256SUMS)" || { echo "Expected one $suffix package in the latest release." >&2; exit 1; }
file=${entry#* }
version=${file#packetread-}
version=${version%"-$suffix"}
bindir=/usr/local/bin
app="$bindir/packetread"
helper="$bindir/packetread-capture"
installed=
if [ -x "$app" ]; then
  installed="$("$app" --version 2>/dev/null)" || installed=
fi
if [ "$installed" = "packetread $version" ] && [ -x "$helper" ]; then
  if [ "$os" = Darwin ] || getcap "$helper" 2>/dev/null | grep -q 'cap_net_raw.*=ep'; then
    echo "Packetread $version is already up to date."
    exit 0
  fi
fi
# releases/latest is a stable release. A prerelease of the same major.minor.patch
# can move to stable, but a build with a higher numeric version should stay put.
case "$installed" in
  "packetread "*)
    current=${installed#packetread }
    if awk -v current="$current" -v latest="$version" 'BEGIN {
      split(current, a, /[.+-]/); split(latest, b, /[.+-]/)
      for (i = 1; i <= 3; i++)
        if (a[i]+0 != b[i]+0) exit !(a[i]+0 > b[i]+0)
      exit 1
    }'; then
      echo "Installed Packetread $current is newer than release $version."
      exit 0
    fi
    echo "Updating Packetread from $current to $version."
    ;;
esac

curl -fsSL "$downloads/$file" -o "$file"
if [ "$os" = Darwin ]; then
  actual="$(shasum -a 256 "$file")"
else
  actual="$(sha256sum "$file")"
fi
if [ "${actual%% *}" != "${entry%% *}" ]; then
  echo "SHA-256 mismatch for $file" >&2
  exit 1
fi

if [ "$os" = Darwin ]; then
  sudo /usr/sbin/installer -pkg "$file" -target /
  echo "Installed. Run: packetread"
  exit 0
fi

tar -xzf "$file"
stem=${file%.tar.gz}
if [ ! -x "$stem/packetread-capture" ] || [ "$("$stem/packetread" --version)" != "packetread $version" ]; then
  echo "Incomplete or mismatched Packetread release: $file" >&2
  exit 1
fi
# The capture helper needs the libpcap runtime, and setcap comes from libcap2-bin.
if command -v apt-get >/dev/null; then
  sudo apt-get install -y libpcap0.8t64 libcap2-bin || sudo apt-get install -y libpcap0.8 libcap2-bin
fi
# CAP_NET_RAW opens the capture socket. CAP_BPF lets live-stats count in the
# kernel; kernels before 5.8 and older setcap versions do not know it, and
# live-stats then counts with libpcap.
# Install the application last so an interrupted update can be retried.
sudo install -m755 "$stem/packetread-capture" "$helper"
sudo setcap cap_net_raw,cap_bpf=ep "$helper" 2>/dev/null ||
  sudo setcap cap_net_raw=ep "$helper"
sudo install -m755 "$stem/packetread" "$app"

"$app" --version
echo "Installed. Run: packetread"
