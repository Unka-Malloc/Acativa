set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
sep=$(printf '\037')
if [ "${CARGO_ENCODED_RUSTFLAGS+x}" != x ]; then
    CARGO_ENCODED_RUSTFLAGS=
    set -f
    for flag in ${RUSTFLAGS-}; do
        CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}${CARGO_ENCODED_RUSTFLAGS:+$sep}$flag"
    done
fi
append_remap() {
    CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}${CARGO_ENCODED_RUSTFLAGS:+$sep}--remap-path-prefix=$1=$2"
}
append_remap "$HOME" "/_build/home"
append_remap "${CARGO_HOME:-$HOME/.cargo}" "/_build/cargo"
append_remap "${RUSTUP_HOME:-$HOME/.rustup}" "/_build/rustup"
append_remap "$root" "/_build/acativa"
export CARGO_ENCODED_RUSTFLAGS
cargo build --release --locked --target wasm32-unknown-unknown -p acativa-wasm
cargo package -p acativa-sdk --locked --allow-dirty
