#!/bin/sh
# Runs what CI runs (.github/workflows/deploy.yaml) short of the release: the
# checks and the package build on this machine, then the gate, acceptance and
# root nft tests in a fresh VM (vm.sh). Needs the build tools CI installs,
# and Docker for the VM; no root.
#
#   test/ci.sh [docker.io|docker-ce]   the Docker to install in the VM
#
# The VM is left running: test/vm.sh ssh to look around, test/vm.sh down to
# delete it.
set -eu
cd "$(dirname "$0")/.."
say() { printf '\n== %s\n' "$*"; }
B=$(mktemp -d)
trap 'rm -rf "$B"' EXIT
trap 'exit 1' INT TERM

say "No third-party Go modules"
if grep -q '^require' go.mod || [ -e go.sum ]; then
	echo "go.mod must have no require lines and there must be no go.sum"
	exit 1
fi

say "Unit tests"
[ -z "$(gofmt -l .)" ] || { echo "gofmt would change:"; gofmt -l .; exit 1; }
go vet ./...
go test ./...

say "Build packages"
VERSION=$(packaging/version.sh)
cp -r . "$B/dfw"
(
	cd "$B/dfw"
	sed -i "1s/^dfw ([^)]*)/dfw ($VERSION)/" debian/changelog
	dpkg-buildpackage -us -uc
	DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -B -us -uc -a arm64 -d -Pcross,nocheck
	cd ..
	lintian --pedantic --fail-on error,warning dfw_*_amd64.changes dfw_*_arm64.changes
)
# The VM has no Go: the nft tests go there as a binary, with their golden files.
go test -c -o "$B/nft.test" ./internal/nft

say "Boot the VM"
test/vm.sh up "${1:-docker.io}"
test/vm.sh put test/gate.sh test/integration.sh "$B"/dfw_*_amd64.deb "$B/nft.test"
tar c -C internal/nft testdata | test/vm.sh ssh 'tar x'

say "Gate test"
test/vm.sh ssh 'PRIO=-150 ./gate.sh q1 && PRIO=-150 N=200 ./gate.sh first'

say "Acceptance tests"
test/vm.sh ssh './integration.sh dfw_*_amd64.deb'

say "Unit tests as root, against the real nft"
test/vm.sh ssh 'DFW_TEST_APPLY=1 ./nft.test'

say "All passed"
