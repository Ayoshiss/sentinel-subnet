#!/bin/sh
# Starts bb, and tells the door when its first set-up is finished (before that bb would show its own welcome page).
rm -f /run/box-screen/ready; mkdir -p -m 700 "$XDG_RUNTIME_DIR"
( until grep -qs "setup done" ~/.bb/setup.log; do sleep 1; done; touch /run/box-screen/ready ) &
exec start.sh "$@"
