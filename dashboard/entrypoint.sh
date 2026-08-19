#!/bin/sh
set -e
mkdir -p /data
chown -R app:app /data
exec su-exec app /app/dashboard "$@"
