#!/bin/sh
# A release build which knows the hot path: builds `haproxy` to write down what
# it does, runs it under a training load on the loopback interface, and builds
# it again with that profile (profile-guided optimisation).
#
#   scripts/release/build.sh [--out FILE] [--profile FILE] [--skip KINDS] [--scale PERCENT]
#
# Needs rustup's toolchain and its llvm-tools. Takes about three release builds'
# time. The result is target/release-pgo/haproxy (or --out). Nothing is written
# outside the target directory; CARGO_TARGET_DIR moves it.
#
#   --profile FILE    use this merged profile and do not train
#   --skip KINDS      leave kinds of load out of the training (see train/main.rs)
#   --scale PERCENT   of the training's requests
#
# `cargo build --release` stays a complete build without any of this.
set -eu

die() { echo "build.sh: $1" >&2; exit 1; }

out='' profile='' skip='' scale=100
while [ $# -gt 0 ]; do
	case $1 in
		--out | --profile | --skip | --scale) [ $# -ge 2 ] || die "$1 needs a value" ;;
		-h | --help) sed -n '2,/^set -eu/{/^set/!s/^# \{0,1\}//p}' "$0"; exit 0 ;;
		*) die "unknown argument $1" ;;
	esac
	case $1 in
		--out) out=$2 ;;
		--profile) profile=$2 ;;
		--skip) skip=$2 ;;
		--scale) scale=$2 ;;
	esac
	shift 2
done

absolute() { case $1 in /*) echo "$1" ;; *) echo "$PWD/$1" ;; esac; }
[ -z "$out" ] || out=$(absolute "$out")
[ -z "$out" ] || mkdir -p "$(dirname "$out")"
[ -z "$profile" ] || profile=$(absolute "$profile")
target=$(absolute "${CARGO_TARGET_DIR:-$(dirname "$0")/../../target}")/release-pgo

# From the workspace's directory rustc and cargo are those of rust-toolchain.toml.
cd "$(dirname "$0")/../.."
command -v cargo >/dev/null && command -v rustc >/dev/null || die "cargo and rustc are needed: https://rustup.rs"
host=$(rustc -vV | sed -n 's/^host: //p')
profdata=$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-profdata
[ -x "$profdata" ] || die "llvm-profdata of the toolchain is missing; get it with: rustup component add llvm-tools"

mkdir -p "$target"

# The flags the caller has set stay, ours follow them. In the encoded form a path
# may hold spaces.
sep=$(printf '\037')
if [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
	flags=$CARGO_ENCODED_RUSTFLAGS$sep
elif [ -n "${RUSTFLAGS:-}" ]; then
	flags=$(printf '%s' "$RUSTFLAGS" | tr -s ' ' '\037')$sep
else
	flags=''
fi

# build DIR FLAGS: `--target` keeps the flags from build scripts and macros.
build() {
	CARGO_TARGET_DIR="$target/$1" CARGO_ENCODED_RUSTFLAGS="$flags$2" \
		cargo build --release --locked --target "$host" -p haproxy
}

trained=no
if [ -z "$profile" ]; then
	trained=yes
	echo "== 1/3: an instrumented build"
	build instrumented "-Cprofile-generate=$target/unused"

	echo "== 2/3: training"
	rustc -O --edition 2024 -o "$target/train" scripts/release/train/main.rs
	work=$(mktemp -d "${TMPDIR:-/tmp}/haproxy-pgo.XXXXXX")
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' INT TERM
	"$target/train" "$target/instrumented/$host/release/haproxy" "$work" --skip "$skip" --scale "$scale" ||
		die "the training load failed"

	# Each of the two processes must have left a profile which counted something.
	for process in front back; do
		set -- "$work/$process"-*.profraw
		[ -s "$1" ] || die "the $process process left no profile"
		most=$("$profdata" show "$@" | sed -n 's/^Maximum function count: //p')
		[ "${most:-0}" -gt 0 ] || die "the profile of the $process process is empty"
	done
	"$profdata" merge -o "$work/merged.profdata" "$work"/*.profraw
	# Cargo does not look into the file a flag names: its name says what it holds.
	sum=$(cksum <"$work/merged.profdata" | tr ' ' '-')
	profile=$target/profile-$sum.profdata
	rm -f "$target"/profile-*.profdata
	cp "$work/merged.profdata" "$profile"
fi

[ -s "$profile" ] || die "$profile is missing or empty"
"$profdata" show "$profile" >/dev/null || die "$profile is no profile of this toolchain"

echo "== 3/3: the build with the profile"
# `pgso`: LLVM would make what the training never ran small and slow, and a
# configuration may well live there. It costs a megabyte of binary.
build optimised "-Cprofile-use=$profile$sep-Cllvm-args=-pgso=false"

out=${out:-$target/haproxy}
cp "$target/optimised/$host/release/haproxy" "$out"
# What performance.py and a reader of figures learn about this file.
if [ "$trained" = yes ]; then how="trained${skip:+ without $skip}"; else how="given profile"; fi
echo "release-pgo ($how, $(rustc -V | cut -d' ' -f2)) sha256=$(sha256sum <"$out" | cut -d' ' -f1)" >"$out.build"
echo "built $out ($(wc -c <"$out" | tr -d ' ') bytes), profile $profile"
