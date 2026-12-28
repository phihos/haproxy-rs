#!/bin/bash
# Run a command in a virtual machine whose kernel has CONFIG_TLS and IPv6.
#
#   vm.sh [-t SECONDS] COMMAND...
#
# The guest sees this machine's root file system under an overlay: the same paths, programs and files,
# and nothing written in the guest reaches the host. The command runs as root in the caller's directory;
# stdout and stderr of the command come out on stdout, its exit status is ours. `modprobe tls` is done and
# `lo` is up with 127.0.0.1 and ::1. No KVM is needed (TCG): expect a tenth of the speed, so give
# comparisons generous timeouts, and do not measure speed here. One VM at a time (flock), 2 GB of memory,
# default limit 600 seconds. What is downloaded stays in $VMDIR (default /var/tmp/haproxy-rs-vm).
set -eu
limit=600
if [ "${1:-}" = -t ]; then limit=$2; shift 2; fi
[ $# -gt 0 ] || { echo "usage: vm.sh [-t SECONDS] COMMAND..." >&2; exit 2; }
case $PWD$PATH${VMDIR:-} in *[[:space:]]*) echo "vm.sh: no white space in paths" >&2; exit 2 ;; esac
# VMKERNEL=linux-image-7.0.0-56-generic takes that kernel instead of the distribution's own (6.8), to see
# what a newer one does, a key update of kTLS for one (6.14). Each has its own directory.
dir=${VMDIR:-/var/tmp/haproxy-rs-vm${VMKERNEL:+-$VMKERNEL}}
mkdir -p "$dir"
# A new number whenever what goes into it changes.
initrd=$dir/initrd-2

exec 9>"$dir/lock"
flock 9

if [ ! -s "$dir/vmlinuz" ] || [ ! -s "$initrd" ] || ! command -v qemu-system-x86_64 >/dev/null; then
    echo "vm.sh: fetching qemu and a kernel (once)" >&2
    if ! command -v qemu-system-x86_64 >/dev/null || [ ! -x /bin/busybox ] || ! command -v cpio >/dev/null || ! command -v zstd >/dev/null; then
        { apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            qemu-system-x86 busybox-static cpio zstd; } >"$dir/apt.log" 2>&1
    fi
    pkg=${VMKERNEL:-$(apt-cache depends linux-image-virtual | sed -n 's/.*Depends: \(linux-image-[0-9].*\)/\1/p' | head -1)}
    version=${pkg#linux-image-}
    rm -rf "$dir/pkgs" "$dir/kroot" "$dir/initramfs"
    mkdir -p "$dir/pkgs" "$dir/kroot" "$dir/initramfs/bin" "$dir/initramfs/modules"
    (cd "$dir/pkgs" && apt-get download "$pkg" "linux-modules-$version" >>"$dir/apt.log" 2>&1)
    for deb in "$dir"/pkgs/*.deb; do dpkg-deb -x "$deb" "$dir/kroot"; done
    cp "$dir/kroot/boot/vmlinuz-$version" "$dir/vmlinuz"
    # Modules in the order they have to be inserted.
    n=10
    # AES-GCM is built in; the other ciphers of kTLS are modules, which nothing loads by itself here.
    for module in netfs 9pnet 9pnet_virtio 9p overlay virtio-rng tls libchacha chacha-x86_64 poly1305-x86_64 \
        chacha20poly1305 ccm; do
        file=$(find "$dir/kroot/lib/modules/$version" -name "$module.ko*" | head -1)
        [ -n "$file" ] || continue
        case $file in
            *.zst) zstd -qd "$file" -o "$dir/initramfs/modules/$n-$module.ko" ;;
            *.xz) xz -dc "$file" >"$dir/initramfs/modules/$n-$module.ko" ;;
            *) cp "$file" "$dir/initramfs/modules/$n-$module.ko" ;;
        esac
        n=$((n + 1))
    done
    cp /bin/busybox "$dir/initramfs/bin/busybox"
    cat >"$dir/initramfs/init" <<'INIT'
#!/bin/busybox sh
b=/bin/busybox
$b mkdir -p /proc /sys /dev /host /rw /root
$b mount -t proc proc /proc
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
for m in /modules/*.ko; do $b insmod $m; done
$b mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=loose,ro hostroot /host
$b mount -t tmpfs -o size=1g tmpfs /rw
$b mkdir /rw/upper /rw/work
$b mount -t overlay -o lowerdir=/host,upperdir=/rw/upper,workdir=/rw/work overlay /root
$b mount -t proc proc /root/proc
$b mount -t sysfs sys /root/sys
$b mount -t devtmpfs dev /root/dev
$b mkdir -p /root/dev/pts /root/dev/shm
$b mount -t devpts devpts /root/dev/pts
$b mount -t tmpfs tmpfs /root/dev/shm
$b ln -s /proc/self/fd /root/dev/fd
$b ln -s /proc/self/fd/0 /root/dev/stdin
$b ln -s /proc/self/fd/1 /root/dev/stdout
$b ln -s /proc/self/fd/2 /root/dev/stderr
$b ifconfig lo 127.0.0.1 up
$b hostname vm
$b stty -F /dev/ttyS1 raw
$b stty -F /dev/ttyS2 raw
# The caller's script is a file of the host, named on the kernel's command line.
for word in $($b cat /proc/cmdline); do
    case $word in vmcommand=*) command=${word#vmcommand=} ;; esac
done
$b chroot /root /bin/bash "$command" >/dev/ttyS1 2>&1 </dev/null
echo "$?" >/dev/ttyS2
$b sync
$b poweroff -f
INIT
    chmod +x "$dir/initramfs/init"
    (cd "$dir/initramfs" && find . | cpio -o -H newc 2>/dev/null | gzip -1 >"$initrd")
    rm -rf "$dir/kroot" "$dir/pkgs"
fi

run=$(mktemp -d "$dir/run.XXXXXX")
trap 'rm -rf "$run"' EXIT
{
    printf 'export HOME=%q PATH=%q LANG=C.UTF-8\n' "${HOME:-/root}" "$PATH"
    printf 'cd %q || exit 126\n' "$PWD"
    printf '%q ' "$@"
    printf '\n'
} >"$run/command"
: >"$run/out"
: >"$run/status"
tail -n +1 -f "$run/out" 9>&- &
shown=$!
accel=(-accel "tcg,thread=multi,tb-size=256")
[ -w /dev/kvm ] && accel=(-accel kvm "${accel[@]}")
status=0
timeout -k 5 "$limit" qemu-system-x86_64 \
    "${accel[@]}" -cpu max -smp 4 -m 2048 \
    -nographic -nodefaults -no-reboot \
    -kernel "$dir/vmlinuz" -initrd "$initrd" \
    -append "console=ttyS0 quiet loglevel=1 panic=-1 random.trust_cpu=on vmcommand=$run/command" \
    -fsdev local,id=root,path=/,security_model=none,readonly=on,multidevs=remap \
    -device virtio-9p-pci,fsdev=root,mount_tag=hostroot \
    -device virtio-rng-pci \
    -serial file:"$run/console" \
    -serial file:"$run/out" \
    -serial file:"$run/status" \
    </dev/null >"$run/qemu" 2>&1 9>&- || status=$?
sleep 0.3
kill "$shown" 2>/dev/null || true
wait 2>/dev/null || true
code=$(tr -d '\r' <"$run/status" | tail -1)
if [ -z "$code" ]; then
    echo "vm.sh: the guest did not report a status (qemu exit $status, limit ${limit}s)" >&2
    tail -15 "$run/console" >&2
    cat "$run/qemu" >&2
    exit 125
fi
exit "$code"
