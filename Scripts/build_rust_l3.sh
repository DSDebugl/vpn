#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET="${1:-aarch64-apple-ios}"
if [[ "$TARGET" == *"sim"* ]]; then
  OUT_DIR="Vendor/RustL3/sim"
  SDK_NAME="iphonesimulator"
else
  OUT_DIR="Vendor/RustL3/device"
  SDK_NAME="iphoneos"
fi
mkdir -p "$OUT_DIR"

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not found; installing rustup..." >&2
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
  export PATH="$HOME/.cargo/bin:$PATH"
fi

rustup target add "$TARGET"

SDKROOT="$(xcrun --sdk "$SDK_NAME" --show-sdk-path)"
export SDKROOT
export IPHONEOS_DEPLOYMENT_TARGET="26.0"

LOCK_ARGS=()
if [[ -f "RustL3/Cargo.lock" ]]; then
  LOCK_ARGS+=(--locked)
fi

echo "Building RustL3 ($TARGET) with SDKROOT=$SDKROOT..."
cargo build \
  --manifest-path RustL3/Cargo.toml \
  --release \
  "${LOCK_ARGS[@]}" \
  --target "$TARGET"

cp -f "RustL3/target/$TARGET/release/libdsvpn_l3.a" "$OUT_DIR/libdsvpn_l3.a"
ls -lh "$OUT_DIR/libdsvpn_l3.a"
