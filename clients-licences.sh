#!/bin/bash
# Write LICENSE-clients.txt: the licences of what the csqtt clients in the release archives are built with. Run it on the
# csqtt fork's tree at the commit client-2.6.1 is built from (NOTICE names it), then commit the file; release.sh ships it
# in both archives.
#   ./clients-licences.sh <csqtt fork tree>
# 1. client-2.6.1's components: the fork's own list of them (ci/third-party.sh --csq-socks: rust-client for x86_64 Linux and
#    Windows, here for macOS too; Rust's standard library and what is ported into the core), made in the fork's pinned build image.
# 2. The runtimes Zig links into the clients built with it — client-2.6.1 and client-2.0.0, and all three Windows clients
#    (read from the binaries: libunwind's messages in all of them, the mingw-w64 runtime's in the .exe files; the Linux
#    client-2.1.9 is amurcanov's own build, which takes them from the system instead): Zig's compiler_rt, LLVM's
#    libunwind and, on Windows, the mingw-w64 runtime — their texts read from the Zig in the image the clients are built in.
set -eu
cd "$(dirname "$0")"
T=$(cd "${1:?usage: ./clients-licences.sh <csqtt fork tree>}" && pwd)
IMG=csqtt-ci-server-win   # the image client-2.6.1 and its .exe are built in (Zig 0.15.2, cargo-zigbuild)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# the fork's lister asks for Linux and Windows; the macOS clients have four crates more (Apple's frameworks)
cp -r "$T/ci" "$tmp/ci"
sed -i 's/"x86_64-pc-windows-gnu")),)/"x86_64-pc-windows-gnu", "aarch64-apple-darwin", "x86_64-apple-darwin")),)/; s/built for x86_64 Linux and "/built for macOS, x86_64 Linux and "/' "$tmp/ci/third-party.py"
"$tmp/ci/third-party.sh" --csq-socks "$tmp/core.txt" "$T"
grep -q '^- security-framework ' "$tmp/core.txt" || { echo "the list lacks what the macOS clients are built with"; exit 1; }
docker run --rm --network none "$IMG" sh -c 'set -e; Z=$(ls -d /opt/zig-*); "$Z/zig" version > /tmp/v
  cat /tmp/v; echo ===; cat "$Z/LICENSE"; echo ===; cat "$Z/lib/libc/mingw/COPYING"; echo ===
  sed -n "/---- LLVM Exceptions to the Apache 2.0 License ----/,/^====/p" "$Z/lib/libunwind/LICENSE.TXT" | sed "\$d"' > "$tmp/zig.txt"
commit=$(git -C "$T" rev-parse --short HEAD 2>/dev/null || echo "?")
tree=$(git -C "$T" rev-parse --short=12 HEAD:rust-client 2>/dev/null || echo "?")   # release.sh checks it against NOTICE's
part(){ awk -v n="$1" 'BEGIN { RS = "===\n" } NR == n { printf "%s", $0 }' "$tmp/zig.txt"; }
{
  echo "csq-socks: the licences of the csqtt clients in its release archives"
  echo
  echo "Part 1 lists what client-2.6.1 (and client-2.6.1.exe, and macOS' two), the CSQTT client core, is built with, as the CSQTT fork lists it"
  echo "(ci/third-party.py --program csq-socks, fork commit $commit, rust-client tree $tree). Part 2 gives the runtimes Zig"
  echo "links into the clients built with it. The clients themselves are under the PolyForm Noncommercial License 1.0.0:"
  echo "NOTICE, LICENSE-csqtt."
  echo
  echo "======== Part 1: client-2.6.1"
  echo
  cat "$tmp/core.txt"
  echo
  echo "======== Part 2: the runtimes Zig $(part 1 | tr -d '\n') links into client-2.6.1 and client-2.0.0, and into all three Windows clients"
  echo
  echo "- Zig's compiler_rt (https://ziglang.org), in every one of them: the MIT License, Zig's text below."
  echo "- LLVM's libunwind (https://llvm.org), in every one of them: the Apache License 2.0 with LLVM Exceptions — under the"
  echo "  exception below, object code embedded this way carries no notice; named here all the same."
  echo "- The mingw-w64 runtime (https://www.mingw-w64.org), in the Windows clients (client-2.6.1.exe, client-2.1.9.exe,"
  echo "  client-2.0.0.exe): its start-up and runtime support, under the Zope Public License 2.1 save the parts marked as"
  echo "  public domain — mingw-w64's COPYING below, as Zig ships it."
  echo
  echo "==== Zig: LICENSE"; echo; part 2; echo
  echo "==== mingw-w64: COPYING"; echo; part 3; echo
  echo "==== LLVM: the LLVM Exceptions to the Apache License 2.0 (its text is in Part 1, under the Apache License 2.0)"; echo; part 4
} > LICENSE-clients.txt
echo "LICENSE-clients.txt: $(wc -l < LICENSE-clients.txt) lines (fork commit $commit, rust-client tree $tree, Zig $(part 1 | tr -d '\n'))"
