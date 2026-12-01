#!/bin/sh
# Free disk on a GitLab Docker-executor runner host by removing leftover job
# containers and idle runner cache volumes once the root filesystem passes a
# usage threshold.
#
#   scripts/ci/runner-cache-gc.sh            # threshold 70%
#   RUNNER_CACHE_GC_THRESHOLD=80 scripts/ci/runner-cache-gc.sh
#   RUNNER_CACHE_GC_CONTAINER_AGE=72h scripts/ci/runner-cache-gc.sh   # default 6h
#
# The runner keeps each project's build directory and cache in Docker volumes
# named runner-<id>-cache-<hash>[-protected]. They are never pruned, and a
# workspace this size adds tens of gigabytes per pipeline, so the disk
# eventually fills and jobs fail with "No space left on device".
#
# A job that ends abnormally, when the host restarts for example, can leave its
# stopped containers behind, and a volume a container references is never idle.
# Containers the runner labels as its own are therefore removed first, when they
# are stopped and were created longer ago than the container age. A running job
# also has stopped containers between its steps, so keep that age above the
# longest job timeout.
#
# Only volumes matching that exact name pattern are touched, and only when no
# container references them (Docker's dangling filter), so a running job keeps
# its volume. The next pipeline rebuilds what was removed, more slowly.
# Install on the runner host with an hourly systemd timer; see docs/guides/CI.md.
set -eu

threshold="${RUNNER_CACHE_GC_THRESHOLD:-70}"
container_age="${RUNNER_CACHE_GC_CONTAINER_AGE:-6h}"
usage="$(df --output=pcent / | tail -n 1 | tr -dc '0-9')"
if [ "$usage" -lt "$threshold" ]; then
  echo "runner-cache-gc: disk at ${usage}% (threshold ${threshold}%); nothing to do"
  exit 0
fi

echo "runner-cache-gc: disk at ${usage}% (threshold ${threshold}%); removing leftover job containers and idle runner cache volumes"
docker container prune --force \
  --filter "label=com.gitlab.gitlab-runner.managed=true" \
  --filter "until=${container_age}"
idle="$(docker volume ls -q --filter dangling=true)"
# grep exits 1 when no volume matches; that is the "nothing idle" case, not
# an error, and it is the only failure swallowed here.
volumes="$(printf '%s\n' "$idle" |
  grep -E '^runner-[0-9a-f]{32}-cache-[0-9a-f]{32}(-protected)?$' || true)"
for volume in $volumes; do
  docker volume rm "$volume"
done
echo "runner-cache-gc: disk now at $(df --output=pcent / | tail -n 1 | tr -d ' ')"
