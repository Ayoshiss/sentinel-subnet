#!/bin/sh
# After bb is up: everything that talks to somebody else's servers goes off, and our look goes on. Safe to run again.
i=0; until bb status >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 60 ] && echo "bb did not start" && exit 1; sleep 1; done
sure() { i=0; until "$@" >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 20 ] && echo "FAILED: $*" && return 1; sleep 1; done; echo "ok: $*"; }  # parts of bb start later than others
sure bb settings general telemetryEnabled false
for t in thread-title commit-message voice; do sure bb settings ai-services set $t off; done
for p in connect bb-account bb-ai provider-codex provider-claude-code provider-acp bb--github-star bb--github-pr-status bb--skills-marketplace bb--local-network push-notifications bb--provider-usage; do sure bb plugin disable $p; done
sure bb settings general onboardingCompletedAt "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
sure bb settings general showKeyboardHints false
sure bb concurrency-limit global 4   # jobs at once; the rest wait their turn. bb allows one per processor, and twelve at once filled 2 GB and took the whole box down (31 Dec)
sure bb settings general idleProviderSessionTimeoutMinutes 5   # an agent that has answered keeps about 120 MB; bb closes it after 30 minutes, we after 5. The chat stays, the next message starts it again
sure bb theme set default   # one grey look; an old box may still have a colour
grep -q FAILED ~/.bb/setup.log && echo "setup incomplete" || echo "setup done"
