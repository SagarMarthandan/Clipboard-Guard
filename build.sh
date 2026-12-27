#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
swiftc -O -o build/clipguard Sources/*.swift
