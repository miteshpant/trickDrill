#!/usr/bin/env bash
# Builds everything for a release into dist/VERSION. Publishes nothing. The same
# commit and Go version give the same files, byte for byte (on Linux).
set -euo pipefail
cd "$(dirname "$0")/.."
v=${1:-}; [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: scripts/release.sh 1.2.3 [folder]" >&2; exit 1; }
out=${2:-dist/$v}; [ ! -e "$out" ] || { echo "$out already exists" >&2; exit 1; }
mkdir -p "$out"; out=$(cd "$out" && pwd); build=$(mktemp -d); trap 'rm -rf "$build"' EXIT
export CGO_ENABLED=0 SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) TZ=UTC; umask 022
sum() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
even=(); if tar --version 2>/dev/null | grep GNU >/dev/null; then even=(--sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner); fi
at=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null || date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${t%/*} arch=${t#*/}; d=$build/$os-$arch; mkdir -p "$d"
  # The parts list below is only true if nothing else is in the program.
  [ "$(GOOS=$os GOARCH=$arch go list -deps -f '{{if not .Standard}}{{.Module.Path}}{{end}}' ./cmd/... | sort -u)" = github.com/miteshpant/trickdrill ] || { echo "$t holds a part that the parts list does not name" >&2; exit 1; }
  GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$v" -o "$d/" ./cmd/trickdrill ./cmd/trickdrill-server
  install -m 644 README.md docs/NOTICE-FOR-EMPLOYEES.md LICENSE LICENSING.md "$d/"
  install -m 644 "$(go env GOROOT)/LICENSE" "$d/LICENSE-GO" # its library is part of the programs
  if [ $os = windows ]; then
    touch -t "$at" "$d"/*; (cd "$d" && zip -qX "$out/trickdrill_${v}_${os}_$arch.zip" $(ls | LC_ALL=C sort))
  else
    tar "${even[@]+"${even[@]}"}" -cf - -C "$d" . | gzip -n >"$out/trickdrill_${v}_${os}_$arch.tar.gz"
  fi
  # The shield is a download of its own: whoever wants only to watch gets nothing that blocks.
  if [ $os != windows ]; then
    s=$build/shield-$os-$arch; mkdir -p "$s"
    [ "$(GOOS=$os GOARCH=$arch go -C cmd/trickdrill-shield list -deps -f '{{if not .Standard}}{{.Module.Path}}{{end}}' . | sort -u | tr '\n' ' ')" = "github.com/miteshpant/rewrap github.com/miteshpant/trickdrill github.com/miteshpant/trickdrill/cmd/trickdrill-shield " ] || { echo "the shield for $t holds a part that its parts list does not name" >&2; exit 1; }
    GOOS=$os GOARCH=$arch go -C cmd/trickdrill-shield build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$v" -o "$s/" .
    install -m 644 docs/SHIELD.md LICENSE LICENSING.md "$d/LICENSE-GO" "$s/"
    if [ $os = linux ]; then install -m 644 packaging/apparmor/trickdrill-shield "$s/apparmor-profile"; fi
    tar "${even[@]+"${even[@]}"}" -cf - -C "$s" . | gzip -n >"$out/trickdrill-shield_${v}_${os}_$arch.tar.gz"
  fi
  if [ $os = linux ] && command -v dpkg-deb >/dev/null; then
    p=$build/deb-$arch; mkdir -p "$p/DEBIAN" "$p/usr/bin" "$p/usr/share/doc/trickdrill"
    cat LICENSE "$d/LICENSE-GO" >"$p/usr/share/doc/trickdrill/copyright"
    cp "$d/trickdrill" "$d/trickdrill-server" "$p/usr/bin/"
    printf 'Package: trickdrill\nVersion: %s\nArchitecture: %s\nMaintainer: TrickDrill <noreply@example.com>\nHomepage: https://github.com/miteshpant/trickdrill\nDescription: Finds out which AI agent would take your keys\n' "$v" $arch >"$p/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$p" "$out/trickdrill_${v}_$arch.deb" >/dev/null
  fi
done
# The parts lists. The programs are our own code and Go's standard library; the shield also holds Rewrap.
rw=$(go -C cmd/trickdrill-shield list -m -f '{{.Version}}' github.com/miteshpant/rewrap)
gov=$(go env GOVERSION); when=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
parts() { # name, more packages, more links
cat >"$out/$1_$v.spdx.json" <<J
{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"$1-$v",
"documentNamespace":"https://github.com/miteshpant/trickdrill/releases/$v/$1/$(git rev-parse HEAD)",
"creationInfo":{"created":"$when","creators":["Tool: scripts/release.sh"]},
"packages":[
{"SPDXID":"SPDXRef-trickdrill","name":"$1","versionInfo":"$v","downloadLocation":"git+https://github.com/miteshpant/trickdrill@$(git rev-parse HEAD)","filesAnalyzed":false,"licenseConcluded":"FSL-1.1-ALv2","licenseDeclared":"FSL-1.1-ALv2","copyrightText":"Copyright 2026 Mitesh Pant"},
{"SPDXID":"SPDXRef-go","name":"go-standard-library","versionInfo":"${gov#go}","downloadLocation":"https://go.dev/dl/","filesAnalyzed":false,"licenseConcluded":"BSD-3-Clause","licenseDeclared":"BSD-3-Clause","copyrightText":"NOASSERTION","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:golang/stdlib@${gov#go}"}]}$2],
"relationships":[
{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-trickdrill"},
{"spdxElementId":"SPDXRef-trickdrill","relationshipType":"STATIC_LINK","relatedSpdxElement":"SPDXRef-go"}$3]}
J
}
parts trickdrill "" ""
parts trickdrill-shield ',{"SPDXID":"SPDXRef-rewrap","name":"rewrap","versionInfo":"'"$rw"'","downloadLocation":"git+https://github.com/miteshpant/rewrap@'"$rw"'","filesAnalyzed":false,"licenseConcluded":"FSL-1.1-ALv2","licenseDeclared":"FSL-1.1-ALv2","copyrightText":"Copyright 2026 Mitesh Pant","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:golang/github.com/miteshpant/rewrap@'"$rw"'"}]}' ',{"spdxElementId":"SPDXRef-trickdrill","relationshipType":"STATIC_LINK","relatedSpdxElement":"SPDXRef-rewrap"}'
(cd "$out" && sum *.tar.gz *.zip $(ls *.deb 2>/dev/null) *.spdx.json >SHA256SUMS)
for p in trickdrill trickdrill-shield; do
  f=$out/$p.rb; sed "s/@VERSION@/$v/g" packaging/$p.rb.in >"$f"
  for t in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
    h=$(grep " ${p}_${v}_$t.tar.gz" "$out/SHA256SUMS" | cut -d' ' -f1); sed -i.bak "s/@$t@/$h/" "$f"; rm "$f.bak"
  done
done
echo "Built in $out:"; ls "$out"
