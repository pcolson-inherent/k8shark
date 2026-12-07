#!/usr/bin/env bash
# Run after the nightly single-node kind capture check, with its fixtures still running.
set -euo pipefail

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

wait_for() {
  local description=$1 deadline=$((SECONDS + 120))
  shift
  echo "Waiting for $description ..."
  until "$@"; do
    (( SECONDS < deadline )) || fail "timed out waiting for $description"
    sleep 2
  done
}

ready_pod() {
  local namespace=$1 selector=$2
  kubectl --request-timeout=5s -n "$namespace" get pods -l "$selector" -o json |
    jq -ce '[.items[]
      | select(.metadata.deletionTimestamp == null and any(.status.conditions[]?; .type == "Ready" and .status == "True"))
      | {name: .metadata.name, uid: .metadata.uid, node: .spec.nodeName, ip: .status.podIP,
         restarts: [.status.containerStatuses[].restartCount]}]
      | select(length == 1) | .[0]'
}

stop_forward() {
  if [[ -n $pf_pid ]]; then
    kill "$pf_pid" 2>/dev/null || true
    wait "$pf_pid" 2>/dev/null || true
    pf_pid=
  fi
}

cleanup() {
  if [[ $? -ne 0 ]]; then
    echo "Expected entry filter: $filter" >&2
    echo "Last workers response: ${workers:-<none>}" >&2
    echo "Last matching entries response: ${entries:-<none>}" >&2
    if [[ -f $pf_log ]]; then
      cat "$pf_log" >&2
    fi
  fi
  stop_forward
  rm -f -- "$pf_log"
}

forward_ready() {
  local port
  kill -0 "$pf_pid" 2>/dev/null || fail "port-forward to hub pod $1 exited"
  port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) -> 8898$/\1/p' "$pf_log")
  [[ -n $port ]] || return 1
  hub="http://127.0.0.1:$port"
  curl -fsS --max-time 3 "$hub/healthz" >/dev/null
}

start_forward() {
  kubectl -n default port-forward --address 127.0.0.1 --pod-running-timeout=5s "pod/$1" :8898 >"$pf_log" 2>&1 &
  pf_pid=$!
  wait_for "port-forward to hub pod $1" forward_ready "$1"
}

live_worker() {
  workers=$(curl -fsS --max-time 3 "$hub/api/workers") &&
    connected_at=$(jq -er --arg node "$node" '.[] | select(.node == $node and .connected and .captureLive
      and (.capturePaused | not)) | .connectedAt | strings | select(length > 0)' <<<"$workers")
}

fresh_entry() {
  entries=$(curl -fsS --max-time 3 -G "$hub/api/entries" --data-urlencode "filter=$filter" \
    --data-urlencode "since=$connected_at" --data-urlencode 'limit=1') &&
    jq -e 'type == "array" and length == 1' <<<"$entries" >/dev/null
}

replacement_ready() {
  replacement=$(ready_pod default "$hub_selector") &&
    [[ $(jq -r '.uid' <<<"$replacement") != "$old_uid" ]]
}

[[ $(kubectl config current-context) == kind-* ]] || fail "expected a local kind kubectl context"
hub_selector=app.kubernetes.io/name=k8shark-hub
worker_selector=app.kubernetes.io/name=k8shark-worker
old_hub=$(ready_pod default "$hub_selector") || fail "expected one Ready hub pod"
worker=$(ready_pod default "$worker_selector") || fail "expected one Ready worker pod"
generator=$(ready_pod demo-traffic app=curl-generator) || fail "expected one Ready curl-generator pod"
old_name=$(jq -r '.name' <<<"$old_hub")
old_uid=$(jq -r '.uid' <<<"$old_hub")
node=$(jq -r '.node' <<<"$worker")
generator_ip=$(jq -r '.ip' <<<"$generator")
filter="protocol == http and node == \"$node\" and src.ip == \"$generator_ip\" and dst.namespace == demo-traffic
  and http.host == \"nginx-target.demo-traffic.svc.cluster.local\" and http.method == GET and request.path == \"/\" and response.status == 200"

pf_pid=
pf_log=$(mktemp)
trap cleanup EXIT
start_forward "$old_name"
wait_for "live AF_PACKET worker on $node at hub $old_name" live_worker
old_connected_at=$connected_at
wait_for "an enriched curl-generator HTTP 200 before restart" fresh_entry

stop_forward
echo "Deleting hub pod $old_name (UID $old_uid); leaving worker and generator running"
kubectl --request-timeout=95s -n default delete pod "$old_name" --timeout=90s ||
  fail "could not delete hub pod $old_name"
wait_for "a Ready hub with a different UID from $old_uid" replacement_ready
new_name=$(jq -r '.name' <<<"$replacement")
new_uid=$(jq -r '.uid' <<<"$replacement")
workers= entries=
start_forward "$new_name"
wait_for "AF_PACKET worker on $node to reconnect to hub $new_name" live_worker
[[ $connected_at != "$old_connected_at" ]] || fail "replacement hub returned the old worker connection time"
# Requests buffered during the outage can arrive after reconnect. Filter by capture time, not arrival.
wait_for "an enriched curl-generator HTTP 200 captured since $connected_at at hub $new_name" fresh_entry

worker_after=$(ready_pod default "$worker_selector") || fail "worker pod is no longer Ready"
generator_after=$(ready_pod demo-traffic app=curl-generator) || fail "curl-generator pod is no longer Ready"
[[ $worker_after == "$worker" ]] || fail "worker changed or restarted: before=$worker after=$worker_after"
[[ $generator_after == "$generator" ]] || fail "curl-generator changed or restarted: before=$generator after=$generator_after"
echo "OK: hub replaced ($old_uid -> $new_uid); unchanged worker on $node reconnected and captured fresh HTTP traffic"
jq -c '.[0] | {id, timestamp, node, statusCode}' <<<"$entries"
