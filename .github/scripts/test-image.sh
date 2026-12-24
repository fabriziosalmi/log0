#!/usr/bin/env bash
# Checks that image $1 stores and finds rows under the restrictions of the Helm chart, also after
# a restart.
set -euo pipefail

name="log0-image-test-$$"
url="http://127.0.0.1:19420"
trap 'docker logs "${name}" || true; docker rm -f "${name}" > /dev/null; docker volume rm "${name}" > /dev/null' EXIT

wait_healthy() {
  for _ in $(seq 50); do
    curl -fs "${url}/health" > /dev/null 2>&1 && return
    sleep 0.2
  done
  echo "the server does not answer" >&2
  exit 1
}

count() {
  curl -fsS "${url}/query" -d 'severity=error | count' | grep -o '"count":[0-9]*'
}

docker run --detach --name "${name}" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --volume "${name}:/data" \
  --publish 127.0.0.1:19420:9420 "$1" > /dev/null
wait_healthy
curl -fsS "${url}/insert/ndjson" --data-binary $'{"severity":"error","msg":"a"}\n{"severity":"info","msg":"b"}\n'
docker kill "${name}" > /dev/null
docker start "${name}" > /dev/null
wait_healthy
[[ "$(count)" == '"count":1' ]]
echo "image test passed"
