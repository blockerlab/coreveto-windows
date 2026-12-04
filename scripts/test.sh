#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.dotnet:$PATH"
if ! command -v dotnet >/dev/null 2>&1; then
  echo "ERROR: .NET 10 SDK (dotnet) is not installed. Run https://dot.net/v1/dotnet-install.sh --channel 10.0 or install via winget/Homebrew." >&2
  exit 1
fi

dotnet build CoreGuard.sln -c Release --nologo -v minimal
dotnet test tests/CoreGuard.Core.Tests/CoreGuard.Core.Tests.csproj -c Release --verbosity normal
