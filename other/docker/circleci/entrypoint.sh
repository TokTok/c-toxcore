#!/bin/sh

set -eux

SANITIZER="${1:-asan}"

cp -a /c-toxcore .
cd c-toxcore
if ! .circleci/cmake-"$SANITIZER"; then
  # If there is no build.ninja, cmake failed.
  [ -f _build/build.ninja ] || cat _build/CMakeFiles/CMakeConfigureLog.yaml
  exit 1
fi
