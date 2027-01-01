#!/bin/bash
# Once, on the build machine (Ubuntu 24.04): the tools that build and try the image.
set -euo pipefail; export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq git python3-venv python3-pip qemu-system-x86 ovmf mtools osslsigncode systemd-container systemd-boot-efi debootstrap apt-utils ubuntu-keyring erofs-utils jq socat uidmap cpio zstd dosfstools
[ -d /opt/mkosi ] || git clone -q --depth 1 -b v25.3 https://github.com/systemd/mkosi /opt/mkosi
/opt/mkosi/bin/mkosi --version
echo READY
