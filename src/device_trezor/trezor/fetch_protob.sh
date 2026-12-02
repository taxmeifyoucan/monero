#!/usr/bin/env sh
set -e

cd "$(dirname "$0")"

if [ ! -d "trezor-common" ]; then
  git clone https://github.com/trezor/trezor-common.git
fi

cd trezor-common
git fetch
git reset --hard 06735a46718edf383e453febf8a870fb71ae1789
cd ..

rm -rf protob
mkdir protob

proto_files="messages.proto messages-common.proto messages-monero.proto messages-management.proto messages-debug.proto options.proto"

for file in ${proto_files}
do
  cp "trezor-common/protob/${file}" protob/
done
cp "trezor-common/COPYING" protob/

# THP messages are maintained in trezor-firmware rather than trezor-common.
THP_REF="98deb5b04179079d8f2a6655410a124e5e95fbda"
curl -fsSL "https://raw.githubusercontent.com/trezor/trezor-firmware/${THP_REF}/common/protob/messages-thp.proto" -o protob/messages-thp.proto

cd protob
echo "Checksums:"
find . -type f -print0 | env LC_ALL=C sort -z | xargs -r0 sha256sum
