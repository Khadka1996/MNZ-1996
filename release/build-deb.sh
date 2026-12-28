#!/usr/bin/env bash
# Makes the .deb packages from built programs and the files in deploy/.
#
#   release/build-deb.sh BIN_DIR [OUT_DIR]      (default: BIN_DIR)
#
#   mnz1996-server   the log server, or its standby: mnz-ingest, mnz-ledger,
#                    mnz-anchor, the units and scripts of deploy/log-server
#                    and deploy/standby
#   mnz1996-witness  mnz-witness, mnz-gossip, witness-ssh
#   mnz1996-agent    a host's mnz-agent and mnz-send, and their unit
#   mnz1996-verify   an auditor's mnz-verify
#
# The units and scripts are those of the installation by hand (INSTALL.md),
# with their paths moved to where packages put files: /usr/bin, /usr/lib/mnz
# and, for what you edit, /etc/mnz. INSTALL-DEB.md is the guide.
#
# The same programs, files and SOURCE_DATE_EPOCH (default: the commit's
# time) give the same bytes: the packages are made in the image pinned in
# build-dist.sh, without network. REVISION (default: 1) is the part of the
# version after the dash. Writes the packages and DEB.SHA256SUMS.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
bins=$(cd "$1" && pwd -P)
out=$(mkdir -p "${2:-$1}" && cd "${2:-$1}" && pwd -P)
IMAGE=$(sed -n 's/^IMAGE="\(.*\)"$/\1/p' "$here/build-dist.sh")
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$top/shield/ledger-rs/Cargo.toml")
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$top" log -1 --format=%ct HEAD 2> /dev/null || date +%s)}

docker run --rm -i --platform linux/amd64 --network none --memory 1g \
  --mount "type=bind,source=$bins,target=/bins,readonly" \
  --mount "type=bind,source=$top/deploy,target=/deploy,readonly" \
  --mount "type=bind,source=$here/deb,target=/deb,readonly" \
  --mount "type=bind,source=$top/LICENSE-MIT,target=/LICENSE-MIT,readonly" \
  --mount "type=bind,source=$out,target=/out" \
  -e SOURCE_DATE_EPOCH="$epoch" -e TZ=UTC -e LC_ALL=C -e VERSION="$version-${REVISION:-1}" \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  "$IMAGE" bash -euo pipefail -s << 'IN'
umask 022
MAINTAINER="MNZ-1996 maintainers <Khadka1996@users.noreply.github.com>"
start() { # NAME PROGRAM...: a new package tree in $R, with its programs
  P=mnz1996-$1; shift
  R=/build/$P PROGRAMS="$*"
  mkdir -p "$R/DEBIAN" "$R/usr/bin" "$R/usr/share/doc/$P"
  local f; for f in "$@"; do install -m 0755 "/bins/$f" "$R/usr/bin/$f"; done
}
# put MODE SRC DEST: a file of deploy/ at its place in the package, the paths
# in it moved to the package's, without its "Install as" line
put() {
  mkdir -p "$(dirname "$R$3")"
  sed -e '/^# Install as /d' \
      -e 's#/usr/local/bin/#/usr/bin/#g' \
      -e 's#/usr/local/lib/mnz/notify-failure#/usr/lib/mnz/notify-failure#g' \
      -e 's#/usr/local/lib/mnz/notify#/etc/mnz/notify#g' \
      -e 's#/usr/local/lib/mnz/#/usr/lib/mnz/#g' "$2" > "$R$3"
  chmod "$1" "$R$3"
}
scripts() { # USER HOME SHELL USEROPTS UNITS KEPT EXTRA: the maintainer scripts
  local s f units=""
  for f in "$R"/usr/lib/systemd/system/*; do [ -e "$f" ] && units="$units ${f##*/}"; done
  for s in postinst prerm postrm; do
    [ "$s" = prerm ] && [ -z "$5" ] && continue
    S_USER=$1 S_HOME=$2 S_SHELL=$3 S_OPTS=$4 S_UNITS=$5 S_KEPT=$6 S_EXTRA=$7 \
    S_PACKAGE=$P S_PROGRAMS=$PROGRAMS S_UNITFILES=${units# } \
      perl -pe 's/ ?\@USEROPTS\@/$ENV{S_OPTS} ? " $ENV{S_OPTS}" : ""/e;
                s/\@(USER|HOME|SHELL|UNITS|KEPT|EXTRA|PACKAGE|PROGRAMS|UNITFILES)\@/$ENV{"S_$1"}/g' \
      "/deb/$s.in" > "$R/DEBIAN/$s"
    sh -n "$R/DEBIAN/$s"
    chmod 0755 "$R/DEBIAN/$s"
  done
}
finish() { # DEPENDS SUMMARY, the description on stdin
  local doc="$R/usr/share/doc/$P" need
  # the newest glibc symbol the programs use
  need=$(cd "$R/usr/bin" && objdump -T $PROGRAMS | grep -o 'GLIBC_[0-9.]*' | cut -c7- | sort -Vu | tail -1)
  { cat /deb/copyright; echo "License: MIT"; sed -n '/^Permission/,$p' /LICENSE-MIT | sed 's/^$/./; s/^/ /'; } > "$doc/copyright"
  printf '%s (%s) unstable; urgency=medium\n\n  * Packages of MNZ-1996 %s.\n\n -- %s  %s\n' \
    "$P" "$VERSION" "${VERSION%-*}" "$MAINTAINER" "$(date -R -d "@$SOURCE_DATE_EPOCH")" \
    | gzip -9n > "$doc/changelog.Debian.gz"
  if [ -d "$R/etc" ]; then (cd "$R" && find etc -type f | sort | sed 's#^#/#') > "$R/DEBIAN/conffiles"; fi
  (cd "$R" && find usr -type f | sort | xargs md5sum) > "$R/DEBIAN/md5sums"
  {
    echo "Package: $P"
    echo "Version: $VERSION"
    echo "Architecture: amd64"
    echo "Maintainer: $MAINTAINER"
    echo "Installed-Size: $(cd "$R" && find etc usr -type f -printf '%s\n' 2> /dev/null | awk '{k += int(($1 + 1023) / 1024)} END {print k}')"
    echo "Depends: libc6 (>= $need), libgcc-s1 (>= 4.2)${1:+, $1}"
    echo "Section: admin"
    echo "Priority: optional"
    echo "Homepage: https://github.com/Khadka1996/MNZ-1996"
    echo "Description: $2"
    sed 's/^$/./; s/^/ /'
    printf ' .\n MNZ-1996 is an experimental research project that has not been\n independently audited: run it beside your existing logging.\n'
  } > "$R/DEBIAN/control"
  find "$R" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  # one xz thread: the number of them changes the bytes
  dpkg-deb --root-owner-group -Zxz --threads-max=1 --build "$R" "/out/${P}_${VERSION}_amd64.deb" > /dev/null
}
U=/usr/lib/systemd/system
rm -f /out/mnz1996-*_"$VERSION"_amd64.deb

start server mnz-ingest mnz-ledger mnz-anchor
for u in mnz-ingest.service mnz-alerts.service mnz-notify-failure@.service \
         mnz-witness-push.service mnz-witness-push.timer; do
  put 0644 "/deploy/log-server/$u" "$U/$u"
done
put 0644 /deploy/standby/mnz-standby.service "$U/mnz-standby.service"
put 0755 /deploy/log-server/notify-failure /usr/lib/mnz/notify-failure
put 0755 /deploy/log-server/witness-push /usr/lib/mnz/witness-push
put 0755 /deploy/log-server/notify /etc/mnz/notify
put 0644 /deb/witness.env /etc/mnz/witness.env
put 0644 /deb/standby.env /etc/mnz/standby.env
put 0644 /deploy/log-server/ingest.env.standby /usr/share/mnz1996-server/ingest.env.standby
scripts mnz /var/lib/mnz /usr/sbin/nologin "" \
  "mnz-ingest.service mnz-standby.service mnz-alerts.service mnz-witness-push.timer" "/etc/mnz/pki and" \
  '# certificates and keys: root writes them, mnz reads them
[ -d /etc/mnz/pki ] || install -d -m 0750 -g mnz /etc/mnz/pki
if [ -z "$2" ]; then
  chown root:mnz /etc/mnz /etc/mnz/pki
  chmod 0750 /etc/mnz /etc/mnz/pki
fi'
finish "passwd, systemd, openssh-client" "tamper-evident log server (MNZ-1996), or its standby" <<'D'
Takes signed events from hosts over mutual TLS, stores them in a log that
cannot be changed unnoticed, signs checkpoints, has them countersigned by a
witness on another machine, and raises alerts. Nothing starts before you
have given it its keys.
D

start witness mnz-witness mnz-gossip
put 0755 /deploy/witness/witness-ssh /usr/lib/mnz/witness-ssh
put 0644 /deploy/witness/authorized_keys.example /usr/share/mnz1996-witness/authorized_keys.example
# a real shell: sshd runs the forced command through it
scripts mnz-witness /var/lib/mnz-witness /bin/sh "" "" "and" ""
finish "passwd, openssh-server" "witness for a tamper-evident log (MNZ-1996)" <<'D'
Countersigns the checkpoints of a log kept on another machine, and only
those that extend what it countersigned before, so the log cannot be
rewritten quietly. The log server reaches it over ssh.
D

start agent mnz-agent mnz-send
put 0644 /deploy/host/mnz-agent.service "$U/mnz-agent.service"
put 0644 /deb/agent.env /etc/mnz/agent.env
scripts mnz-agent /var/lib/mnz-agent /usr/sbin/nologin "--groups systemd-journal" "mnz-agent.service" "and" ""
finish "passwd, systemd" "sends a host's journal to a tamper-evident log (MNZ-1996)" <<'D'
Signs each entry of the systemd journal on the host and sends it to an
MNZ-1996 log server over mutual TLS. Nothing starts before the host has
joined.
D

start verify mnz-verify
finish "" "offline verifier for MNZ-1996 logs" <<'D'
Checks proofs from an MNZ-1996 log against the keys an auditor trusts,
without contacting anyone.
D

cd /out
sha256sum mnz1996-*_"$VERSION"_amd64.deb > DEB.SHA256SUMS
chown "$HOST_UID:$HOST_GID" mnz1996-*_"$VERSION"_amd64.deb DEB.SHA256SUMS
IN
cat "$out/DEB.SHA256SUMS"
