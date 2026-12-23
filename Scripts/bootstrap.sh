#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p App/Licenses
if [[ -f LICENSE ]]; then
  cp LICENSE App/Licenses/
fi
if ! command -v xcodegen >/dev/null; then
  echo '请先安装 XcodeGen：brew install xcodegen' >&2
  exit 1
fi
xcodegen generate
