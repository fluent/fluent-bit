#!/bin/bash
set -eu

# Generate checksums for local Windows binaries

SOURCE_DIR=${SOURCE_DIR:?}

pushd "$SOURCE_DIR"
packages=(*.exe *.zip)

# Older releases may not produce MSI packages.
shopt -s nullglob
packages+=(*.msi)

for package in "${packages[@]}"
do
    echo "$package"
    sha256sum "$package" > "$package.sha256"
done
popd
