#!/bin/sh
# Build the package on an OPNsense host by SSH and copy it to dist/. Installs nothing.
set -eu
if [ $# -ne 1 ]; then
    echo "Usage: $0 root@<firewall>" >&2
    exit 2
fi
cd "$(dirname "$0")"
rm -rf dist
mkdir dist
# sh -c, because the login shell of root is csh
tar -czf - Makefile pkg-descr +POST_INSTALL +POST_DEINSTALL src |
    ssh "$1" "sh -c 'set -e; dir=\$(mktemp -d); trap \"rm -rf \$dir\" EXIT; cd \$dir; tar -xzf -; make package >&2; tar -cf - dist'" |
    tar -xf -
ls dist/*.pkg
