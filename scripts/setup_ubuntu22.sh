#!/usr/bin/env bash
set -euo pipefail

sudo apt update
sudo apt install -y \
  python3 python3-pip python3-venv \
  binwalk squashfs-tools u-boot-tools \
  qemu-user qemu-user-static binfmt-support \
  file gdb-multiarch strace ltrace patchelf \
  afl++ \
  build-essential

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo
echo "Ready. Activate with:"
echo "  source .venv/bin/activate"
