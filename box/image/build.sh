#!/bin/bash
# On the build machine: sudo bash build.sh real|made-up. Prints the fingerprint of the image. made-up: the AI is a stand-in, for tests that must not cost anything.
set -euo pipefail; cd "$(dirname "$0")"; mkdir -p mkosi.output; case "${1:-}" in real|made-up) cp "ai/$1.py" ai/now.py;; *) echo "say which AI: real or made-up" >&2; exit 1;; esac
find mkosi.extra -type d -exec chmod 0755 {} +; find mkosi.extra -type f -exec chmod 0644 {} +; chmod 755 mkosi.build.chroot mkosi.postinst.chroot
/opt/mkosi/bin/mkosi --force build
ls -l mkosi.output/; python3 tools/scripts/tdx_eventlog.py image mkosi.output/sentinel-box.efi | head -1; echo "BUILD-DONE $1"
