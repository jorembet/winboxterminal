#!/usr/bin/env bash
# Build wbterm untuk Linux (x86_64, arm64, armv6, armv7) dan Windows (x86_64)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DIST_DIR="$SCRIPT_DIR/dist"
ZIG_DIR="${ZIG_DIR:-/tmp/zig-0.14.0}"
mkdir -p "$DIST_DIR"

if [[ ! -x "$ZIG_DIR/zig" ]]; then
  echo "Downloading zig 0.14.0 to $ZIG_DIR ..."
  mkdir -p "$ZIG_DIR"
  curl -fsSL https://ziglang.org/download/0.14.0/zig-linux-x86_64-0.14.0.tar.xz \
    | tar -xJ --strip-components=1 -C "$ZIG_DIR"
fi

make_zig_cc() {
  local wrapper="$1" zig_target="$2" extra="${3:-}"
  cat <<EOF > "$wrapper"
#!/usr/bin/env bash
args=()
for a in "\$@"; do
  case "\$a" in
    --target=*|-Wl,--fix-cortex-a53-843419) ;;
    *) args+=("\$a") ;;
  esac
done
exec "$ZIG_DIR/zig" cc -target $zig_target $extra "\${args[@]}"
EOF
  chmod +x "$wrapper"
}

make_zig_cc /tmp/zig-arm64-cc aarch64-linux-musl
make_zig_cc /tmp/zig-armv6-cc arm-linux-musleabihf "-mcpu=arm1176jzf_s"
make_zig_cc /tmp/zig-armv7-cc arm-linux-musleabihf "-mcpu=cortex_a7"

install_bin() {
  local src="$1" dst="$2"
  cp "$src" "$dst.tmp"
  chmod +x "$dst.tmp"
  mv -f "$dst.tmp" "$dst"
}

echo "==> [1/5] Linux x86_64"
cargo build --release --target x86_64-unknown-linux-gnu --manifest-path "$SCRIPT_DIR/Cargo.toml"
install_bin "$SCRIPT_DIR/target/x86_64-unknown-linux-gnu/release/wbterm" "$DIST_DIR/wbterm-linux-x86_64"

echo "==> [2/5] Linux ARM64 (aarch64 static musl)"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/tmp/zig-arm64-cc \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=no" \
cargo build --release --target aarch64-unknown-linux-musl --manifest-path "$SCRIPT_DIR/Cargo.toml"
install_bin "$SCRIPT_DIR/target/aarch64-unknown-linux-musl/release/wbterm" "$DIST_DIR/wbterm-linux-arm64"

echo "==> [3/5] Linux ARMv6 / ARM32 (armhf static musl)"
CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_LINKER=/tmp/zig-armv6-cc \
CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="-C link-self-contained=no" \
cargo build --release --target arm-unknown-linux-musleabihf --manifest-path "$SCRIPT_DIR/Cargo.toml"
install_bin "$SCRIPT_DIR/target/arm-unknown-linux-musleabihf/release/wbterm" "$DIST_DIR/wbterm-linux-armv6"
install_bin "$SCRIPT_DIR/target/arm-unknown-linux-musleabihf/release/wbterm" "$DIST_DIR/wbterm-linux-arm32"

echo "==> [4/5] Linux ARMv7 (armhf static musl)"
CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=/tmp/zig-armv7-cc \
CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="-C link-self-contained=no" \
cargo build --release --target armv7-unknown-linux-musleabihf --manifest-path "$SCRIPT_DIR/Cargo.toml"
install_bin "$SCRIPT_DIR/target/armv7-unknown-linux-musleabihf/release/wbterm" "$DIST_DIR/wbterm-linux-armv7"

echo "==> [5/5] Windows x86_64 (mingw-gnu)"
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
cargo build --release --target x86_64-pc-windows-gnu --manifest-path "$SCRIPT_DIR/Cargo.toml"
install_bin "$SCRIPT_DIR/target/x86_64-pc-windows-gnu/release/wbterm.exe" "$DIST_DIR/wbterm-windows-x86_64.exe"

chmod +x "$DIST_DIR"/wbterm-linux-*
echo ""
echo "=== Hasil Build ($DIST_DIR) ==="
ls -lh "$DIST_DIR"
file "$DIST_DIR"/*
