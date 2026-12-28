#!/usr/bin/env bash
# Run on the fork only. The workflow checks out the PR in ./head and keeps
# the base Rust sources in the parent checkout. Append one test-only module.
set -euo pipefail
base=a95afb8c281820c77e3fb974d17041442ac321dd
case "$1" in
  statsd)
    file=src/sources/statsd/parser.rs
    args=(-p vector --no-default-features --features sources-statsd)
    ;;
  octet)
    file=lib/codecs/src/decoding/framing/octet_counting.rs
    args=(-p codecs --features syslog)
    ;;
  *) exit 2 ;;
esac
git -C head diff --exit-code -- "$file"
echo "Comparing $base to $(git -C head rev-parse HEAD)"
{
  echo '#[cfg(test)] mod comparison { use super::*;'
  if [[ "$1" == statsd ]]; then
    echo 'use regex::Regex; use std::sync::LazyLock;'
    git show "$base:$file" | sed -n '/^static WHITESPACE:/p; /^static NONALPHANUM:/p; /^fn sanitize_key(/,/^}/p' | sed 's/fn sanitize_key(/fn baseline(/'
  else
    echo 'impl OctetCountingDecoder {'
    git show "$base:$file" | sed -n '/^    fn octet_decode(/,/^    }$/p' | sed 's/fn octet_decode(/fn baseline(/'
    echo '}'
  fi
  cat .github/comparison/{timing,"$1"}.rs
  echo '}'
} >> "head/$file"
cd head
cargo test --release --locked "${args[@]}" --lib comparison::compare_ -- --nocapture --test-threads=1
