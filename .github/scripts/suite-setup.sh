#!/usr/bin/env bash
# Put the ZIP readers tests/harness.roc drives on the PATH of a bare GitHub
# runner. The required gate gets them from the flake's dev shell, but the
# per operating system legs run ./tests.roc straight on the runner image,
# which is missing bsdtar in two different ways.
#
# suite.yml hands this to bash, so it cannot be a .roc script.
set -euo pipefail

case "$(uname -s)" in
  Linux)
    # The Ubuntu image ships unzip and 7z but not libarchive's tar.
    sudo apt-get update -qq
    sudo apt-get install -y -qq libarchive-tools
    command -v bsdtar > /dev/null
    ;;
  *)
    # Windows ships libarchive's tar as tar.exe. Cmd spawns bsdtar by name and
    # CreateProcess only resolves .exe, so a copy under that name is what
    # makes it reachable. RUNNER_TEMP is a backslash path here, and the PATH
    # entry takes effect from the next step on.
    dest="${RUNNER_TEMP//\\//}/bsdtar"
    mkdir -p "$dest"
    cp /c/Windows/System32/tar.exe "$dest/bsdtar.exe"
    echo "$dest" >> "$GITHUB_PATH"
    # GitHub's Windows image has no unzip any more. MSYS2's is copied out with
    # the libraries it needs, since the rest of its bin folder would hide
    # programs the tests expect. The PATH entry takes effect from the next step
    # on, and this one looks unzip up below.
    unzip_dir="${RUNNER_TEMP//\\//}/unzip"
    mkdir -p "$unzip_dir"
    /c/msys64/usr/bin/bash.exe -lc "pacman -Sy --noconfirm --needed unzip && cp /usr/bin/unzip.exe \$(ldd /usr/bin/unzip.exe | grep -o '/usr/bin/msys-[^ ]*') '$unzip_dir/'"
    echo "$unzip_dir" >> "$GITHUB_PATH"
    PATH="$(cygpath -u "$unzip_dir"):$PATH"
    ;;
esac

command -v unzip > /dev/null
command -v 7z > /dev/null
echo "unzip, bsdtar and 7z are available"
