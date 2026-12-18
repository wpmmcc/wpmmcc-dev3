#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
/bin/busybox --install -s
trap 'printf "\ninit-exit:%s\n" "$?"; /bin/busybox poweroff -f' EXIT
echo stage:mount
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
test "$(uname -m)" = aarch64
echo stage:virtio
modprobe -a virtio_mmio virtio_blk virtio_net squashfs || true
for n in $(seq 1 30); do
    set -- /sys/block/vd*
    if [ "$#" = "$((4 + @DELIVERY@))" ] && [ -d /sys/class/net/eth0 ]; then break; fi
    sleep 1
done
echo stage:rootfs
mkdir /guest
mount -t tmpfs -o size=3G tmpfs /guest
tar -xzf /root.tar.gz -C /guest
mkdir -p /guest/modules /guest/run /guest/sys /guest/dev /guest/proc
# virtio-mmio enumeration order depends on kernel device discovery.
for device in /sys/block/vd*; do
    serial=$(cat "$device/serial")
    case "$serial" in
        modules) mount -t squashfs -o ro "/dev/${device##*/}" /guest/modules ;;
        image[012]) ln -s "/dev/${device##*/}" "/guest/$serial" ;;
        delivery)
            test @DELIVERY@ = 1
            test "$(cat "$device/ro")" = 0
            test "$(cat "$device/size")" = 25165824
            ln -s "/dev/${device##*/}" /guest/delivery ;;
        *) exit 1 ;;
    esac
done
ln -s /modules/modules /guest/lib/modules
for fs in dev proc sys; do mount -o bind "/$fs" "/guest/$fs"; done
echo stage:network
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
# Keep the script off stdin so Compose cannot consume subsequent shell commands.
cat > /guest/probe.sh <<'GUEST'
trap 'rc=$?; printf "\nguest-exit:%s\n" "$rc"; if [ "$rc" != 0 ]; then df -h / /var/lib; df -i / /var/lib; fi' EXIT
echo stage:cgroups
mkdir -p /dev/pts /dev/shm /sys/fs/cgroup
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
mount -t cgroup2 none /sys/fs/cgroup
if [ @DELIVERY@ = 1 ]; then
    for link in fd:self/fd stdin:self/fd/0 stdout:self/fd/1 stderr:self/fd/2; do
        test -L "/dev/${link%%:*}" || ln -s "/proc/${link#*:}" "/dev/${link%%:*}"
    done
fi
echo stage:signed-packages
cat > /etc/apk/repositories <<'REPOS'
@REPO@/main
@REPO@/community
REPOS
apk update
echo stage:package-install
apk add docker-engine docker-cli docker-cli-compose docker-cli-buildx busybox-extras socat
if [ @DELIVERY@ = 1 ]; then
    echo stage:delivery-storage
    apk add e2fsprogs
    grep -qw ext4 /proc/filesystems || modprobe ext4
    test -b /delivery
    mkfs.ext4 -q -m 0 /delivery
    mkdir -p /var/lib
    mount -t ext4 /delivery /var/lib
    grep -q ' /var/lib ext4 rw,' /proc/mounts
    mkdir -p /var/lib/docker-tmp
    export DOCKER_TMPDIR=/var/lib/docker-tmp
    df -h /var/lib
fi
for module in bridge veth; do
    test -d "/sys/module/$module" || modprobe "$module"
done
echo stage:engine
dockerd --host unix:///run/docker.sock --storage-driver=vfs --bridge=none \
    --iptables=false --ip6tables=false --ip-forward=false --ip-masq=false --userland-proxy=true >/tmp/daemon.log 2>&1 &
daemon=$!
export DOCKER_HOST=unix:///run/docker.sock
for n in $(seq 1 90); do
    if ! kill -0 "$daemon"; then
        cat /tmp/daemon.log
        exit 1
    fi
    if [ -S /run/docker.sock ] && docker info >/dev/null 2>&1; then break; fi
    sleep 1
done
test "$(docker info --format '{{.OSType}}/{{.Architecture}}')" = linux/aarch64
major=$(docker version --format '{{.Server.Version}}' | cut -d. -f1)
test "$major" -ge 28
docker compose version
echo stage:load-images
index=0
for image in nginx:1.27-alpine python:3.12-slim postgres:16-alpine; do
    case "$image" in
        nginx:*) printf '\nstage:load-nginx\n' ;;
        python:*) printf '\nstage:load-python\n' ;;
        postgres:*) printf '\nstage:load-postgres\n' ;;
    esac
    docker load < "/image$index"
    platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
    test "$platform" = linux/arm64
    df -h /
    df -i /
    index=$((index+1))
done
echo stage:images-verified
echo stage:compose-build
mkdir -p /fixture/root/bin /fixture/root/lib
cd /fixture
cp -L /bin/busybox root/bin/
mkdir root/http
cp -L /bin/busybox-extras root/http/busybox
mkdir root/www
printf '%s' '@TOKEN@' > root/www/@TOKEN@
cp -L /lib/ld-musl-aarch64.so.1 root/lib/
printf '%s\n' 'FROM scratch' 'COPY root/ /' 'USER 65534:65534' 'CMD ["/bin/busybox","uname","-m"]' > Dockerfile
cat > compose.yaml <<'YAML'
name: fixture
services:
  check:
    build:
      context: .
      network: none
    network_mode: none
    read_only: true
    cap_drop: [ALL]
  http:
    image: fixture-check
    command: ["/http/busybox", "httpd", "-f", "-p", "8080", "-h", "/www"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    ports: ["127.0.0.1:18080:8080"]
networks:
  default:
    driver_opts:
      com.docker.network.bridge.enable_ip_masquerade: "false"
YAML
docker compose --progress plain build
printf '\nstage:compose-run\n'
arch=$(docker compose run --no-deps --rm -T check)
printf '\nstage:verify-arch\n'
test "$arch" = aarch64
printf '\nstage:http-up\n'
docker compose up -d --no-build --pull never http
if [ @DELIVERY@ = 1 ]; then
    printf '\nstage:fixture-exec\n'
    container=$(docker compose ps -q http)
    if ! docker exec "$container" /bin/busybox uname -m >/tmp/exec-result 2>&1; then
        cat /tmp/exec-result
        exit 1
    fi
    test "$(cat /tmp/exec-result)" = aarch64
fi
binding=$(docker compose port http 8080)
test "$binding" = 127.0.0.1:18080
printf '\nstage:windows-http\n'
socat TCP4-LISTEN:18081,bind=10.0.2.15,reuseaddr,fork TCP4:127.0.0.1:18080 &
relay=$!
response=$(wget -T 45 -qO- @REPO@/verify-http)
test "$response" = verified
kill -TERM "$relay"
rc=0
wait "$relay" || rc=$?
test "$rc" = 0 || test "$rc" = 143
printf '\nstage:compose-down\n'
docker compose --progress plain down --volumes --rmi local
printf '\nstage:check-containers\n'
remaining=$(docker ps -aq)
test -z "$remaining"
networks=$(docker network ls -q --filter label=com.docker.compose.project=fixture)
test -z "$networks"
control=stop
relay_failed=0
@CONTROL@
printf '\nstage:daemon-term\n'
kill -TERM "$daemon"
printf '\nstage:daemon-wait\n'
wait "$daemon"
printf '\nstage:daemon-stopped\n'
if [ @DELIVERY@ = 1 ]; then
    df -h /var/lib
    umount /var/lib
    echo stage:delivery-unmounted
fi
test "$relay_failed" = 0
test "$control" = stop
GUEST
if [ @DELIVERY@ = 1 ]; then
    # Keep PID 1 and the container runtime in the same root for namespace entry.
    cat > /guest/ci-start <<'START'
trap 'printf "\ninit-exit:%s\n" "$?"; /bin/busybox poweroff -f' EXIT
/bin/sh -eu /probe.sh </dev/null
printf '\n%s\n' '@MARKER@'
START
    exec /bin/busybox switch_root /guest /bin/sh -eu /ci-start
fi
chroot /guest /bin/sh -eu /probe.sh </dev/null
printf '\n%s\n' '@MARKER@'
