#!/usr/bin/env bash
# Сборка на Linux/macOS (нужен .NET 8 SDK). Результат: out/IpGuard-Setup.exe и out/IpGuard-win-x64.zip
set -euo pipefail
cd "$(dirname "$0")"
rm -rf out && mkdir -p out/app
for p in IpGuard.Service IpGuard.Launcher IpGuard.Config; do
  dotnet publish "src/$p" -c Release -r win-x64 --self-contained true -o out/app
done
cp install/*.ps1 out/app/
(cd out/app && rm -f *.pdb && zip -qr ../payload.zip .)
dotnet publish src/IpGuard.Setup -c Release -r win-x64 -p:PayloadZip="$PWD/out/payload.zip" -o out/setup
cp out/setup/IpGuard-Setup.exe out/
mv out/payload.zip out/IpGuard-win-x64.zip
rm -rf out/setup
echo "Готово: out/IpGuard-Setup.exe, out/IpGuard-win-x64.zip"
