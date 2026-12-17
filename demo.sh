#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ -x .venv/bin/python ]; then
  python=.venv/bin/python
else
  python=${PYTHON:-python3}
fi
export PYTHONDONTWRITEBYTECODE=1
"$python" -m pytest -q -p no:cacheprovider
"$python" exercise.py
