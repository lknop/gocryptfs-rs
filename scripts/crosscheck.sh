#!/bin/bash
# Cross-check gocryptfs-rs against the reference gocryptfs on a machine with
# FUSE. Needs: gocryptfs, fusermount3, rsync, getfattr/setfattr (attr), and
# the gcfs example binary (cargo build --release --example gcfs).
#
#   crosscheck.sh <gcfs> <workdir> [fixtures-dir]
#
# For each volume flavour:
#   A) Rust creates the volume and imports a tree; gocryptfs -fsck and a real
#      mount must show the same tree. gocryptfs then modifies it, and Rust
#      must read back what the mount showed, fuzz on top, and gocryptfs must
#      again agree.
#   B) gocryptfs creates and fills the volume; Rust must read it, fuzz on it,
#      and gocryptfs must agree.
#   C) Rust fuzzes copies of the legacy example volumes; gocryptfs must agree.
set -u
G=$1
W=$2
FIX=${3:-}
PW=test
export GCFS_PASSWORD=$PW
FAIL=0

fail() { echo "FAIL: $*"; FAIL=1; }

mnt() { gocryptfs -q -extpass "echo $PW" "$1" "$2" || fail "mount $1"; }
umnt() { fusermount3 -u "$1" || fail "unmount $1"; }
# The reference -fsck reports false "error looking up" errors in directories
# with more than ~20 subdirectories, even on volumes only gocryptfs touched. Ignore exactly those lines and the
# summary; anything else is a real finding.
fsck() {
  gocryptfs -q -fsck -extpass "echo $PW" "$1" >"$W/fsck.log" 2>&1
  if grep -v -e '^fsck: error looking up ' -e '^fsck summary: ' "$W/fsck.log" | grep -q .; then
    fail "fsck $1"; grep -v '^fsck: error looking up ' "$W/fsck.log" | head -20
  fi
}

# Compare two trees: content, types, modes, sizes, link counts, symlink
# targets and user.* xattrs.
cmp_trees() {
  local a=$1 b=$2 ok=0
  diff -r --no-dereference "$a" "$b" >"$W/diff.log" 2>&1 || { cat "$W/diff.log" | head -20; ok=1; }
  (cd "$a" && find . -mindepth 1 -printf '%p %y %m %n %l\n' | sort) >"$W/a.lst"
  (cd "$b" && find . -mindepth 1 -printf '%p %y %m %n %l\n' | sort) >"$W/b.lst"
  diff "$W/a.lst" "$W/b.lst" | head -20 || true
  cmp -s "$W/a.lst" "$W/b.lst" || ok=1
  (cd "$a" && find . -mindepth 1 -type f -printf '%p %s\n' | sort) >"$W/a.sz"
  (cd "$b" && find . -mindepth 1 -type f -printf '%p %s\n' | sort) >"$W/b.sz"
  cmp -s "$W/a.sz" "$W/b.sz" || { diff "$W/a.sz" "$W/b.sz" | head; ok=1; }
  for d in "$a" "$b"; do
    (cd "$d" && find . -mindepth 1 ! -type l | sort | while read -r f; do
      echo "== $f"; getfattr -h -d -m '^user\.' -e hex "$f" 2>/dev/null | grep -v '^#' | grep -v '^$' | sort
    done) >"$d.xattr"
  done
  cmp -s "$a.xattr" "$b.xattr" || { diff "$a.xattr" "$b.xattr" | head; ok=1; }
  return $ok
}

# A tree with the interesting cases, in plain directory $1.
populate() {
  local d=$1
  local L255 N240 M200
  L255=$(printf 'L%.0s' {1..255}); N240=$(printf 'n%.0s' {1..240}); M200=$(printf 'M%.0s' {1..200})
  mkdir -p "$d/dir/sub" "$d/$L255/inner" "$d/ünïcödé dir"
  for s in 0 1 15 16 17 4095 4096 4097 100000 1048589; do head -c $s /dev/urandom >"$d/dir/f$s"; done
  truncate -s 10M "$d/sparse"
  dd if=/dev/urandom of="$d/sparse" bs=1 count=100 seek=5000000 conv=notrunc status=none
  ln -s dir/f1 "$d/rel"; ln -s /a/b/c/d "$d/abs"; ln -s "$N240" "$d/dir/$M200"
  ln "$d/dir/f4096" "$d/hardlink"; ln "$d/dir/f4096" "$d/$L255/$N240"
  echo hello >"$d/dir/$N240"; echo ü >"$d/ünïcödé dir/$N240.txt"
  setfattr -n user.foo -v bar "$d/dir/f1"; setfattr -n user.DOSATTRIB -v 0x0102ff "$d/dir"
  setfattr -n user.empty "$d/dir/f0"
  [ -d /usr/share/doc ] && cp -a /usr/share/doc "$d/doc"
  chmod 640 "$d/dir/f0"; chmod 700 "$d/dir/sub"; chmod 751 "$d/$L255"
}

# Modifications done through a gocryptfs mount ($1).
go_modify() {
  local d=$1 M200
  M200=$(printf 'M%.0s' {1..200})
  dd if=/dev/urandom of="$d/dir/f100000" bs=1000 count=3 seek=7 conv=notrunc status=none
  truncate -s 3000 "$d/dir/f1048589"; truncate -s 200000 "$d/dir/f17"
  printf 'appended' >>"$d/dir/f4095"
  mv "$d/dir" "$d/$M200"; mkdir "$d/new"; mv "$d/$M200/sub" "$d/new/"
  rm -f "$d/abs"; ln -s "/other/target" "$d/abs"
  setfattr -n user.foo -v changed "$d/$M200/f1"; setfattr -x user.DOSATTRIB "$d/$M200"
  mkdir -p "$d/go"; populate "$d/go"
}

flavours=("" "-plaintextnames" "-deterministic-names" "-xchacha" "-aessiv" "-longnamemax 62")

run() {
  local i=0
  for fl in "${flavours[@]}"; do
    i=$((i + 1))
    local rflag=${fl/-/--}
    echo "### flavour '${fl:-default}'"
    local T=$W/f$i
    mkdir -p "$T"/{A.c,A.m,A.p0,A.p1,B.c,B.m,B.p}

    # A) Rust creates and writes.
    $G init "$T/A.c" $rflag || fail "rust init"
    populate "$T/A.p0"
    $G import "$T/A.c" "$T/A.p0" || fail "rust import"
    fsck "$T/A.c"
    mnt "$T/A.c" "$T/A.m"
    cmp_trees "$T/A.m" "$T/A.p0" || fail "A: gocryptfs view after rust import"
    go_modify "$T/A.m"
    rsync -aHX "$T/A.m/" "$T/A.p1/"
    umnt "$T/A.m"
    $G compare "$T/A.c" "$T/A.p1" || fail "A: rust view after gocryptfs modifications"
    $G fuzz "$T/A.c" "$T/A.p1" $i 3000 || fail "A: rust fuzz"
    fsck "$T/A.c"
    mnt "$T/A.c" "$T/A.m"
    cmp_trees "$T/A.m" "$T/A.p1" || fail "A: gocryptfs view after rust fuzz"
    umnt "$T/A.m"

    # B) gocryptfs creates and writes.
    gocryptfs -q -init -scryptn 10 -extpass "echo $PW" $fl "$T/B.c" >/dev/null || fail "go init"
    mnt "$T/B.c" "$T/B.m"
    populate "$T/B.m"
    rsync -aHX "$T/B.m/" "$T/B.p/"
    umnt "$T/B.m"
    $G compare "$T/B.c" "$T/B.p" || fail "B: rust view of gocryptfs volume"
    $G fuzz "$T/B.c" "$T/B.p" $((i + 100)) 3000 || fail "B: rust fuzz"
    fsck "$T/B.c"
    mnt "$T/B.c" "$T/B.m"
    cmp_trees "$T/B.m" "$T/B.p" || fail "B: gocryptfs view after rust fuzz"
    umnt "$T/B.m"
  done

  # C) Legacy example volumes.
  if [ -n "$FIX" ]; then
    for v in v0.7 v0.7-plaintextnames v0.9 v1.1-aessiv v1.3 v2.2-deterministic-names v2.2-xchacha; do
      echo "### legacy $v"
      local T=$W/legacy-$v
      mkdir -p "$T"/{p,m}
      cp -a "$FIX/$v" "$T/c"
      $G export "$T/c" "$T/p" || fail "export $v"
      $G fuzz "$T/c" "$T/p" 7 3000 || fail "legacy fuzz $v"
      fsck "$T/c"
      mnt "$T/c" "$T/m"
      cmp_trees "$T/m" "$T/p" || fail "legacy $v: gocryptfs view after rust fuzz"
      umnt "$T/m"
    done
  fi
}

rm -rf "$W"; mkdir -p "$W"
run
if [ $FAIL = 0 ]; then echo "ALL CROSS-CHECKS PASSED"; else echo "SOME CROSS-CHECKS FAILED"; fi
exit $FAIL
