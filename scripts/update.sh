#!/bin/sh
set -e
pnpm update
cd tests-browser && pnpm update && cd ../example
pnpm update && cd ..
