#!/usr/bin/env bash
set -euo pipefail

nodes=$(kubectl get nodes -o json)
if ! jq -e '(.items | length) > 0 and
  all(.items[]; .status.nodeInfo.operatingSystem == "linux" and .status.nodeInfo.architecture == "amd64")' \
  <<<"$nodes" >/dev/null; then
  jq -r '.items[] | "\(.metadata.name): \(.status.nodeInfo.operatingSystem)/\(.status.nodeInfo.architecture)"' \
    <<<"$nodes" >&2
  echo "FAIL: this TLS test requires Linux/amd64 nodes; the eBPF probes use the x86-64 register ABI" >&2
  exit 1
fi

tmp=$(mktemp -d)
hub_pid=
target_pid=
cleanup() {
  for pid in "$hub_pid" "$target_pid"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -f -- "$tmp/cert.pem" "$tmp/key.pem" "$tmp/hub.log" "$tmp/target.log"
  rmdir -- "$tmp"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=nightly-tls \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$tmp/key.pem" -out "$tmp/cert.pem"
kubectl -n demo-traffic create secret tls tls-target \
  --key="$tmp/key.pem" --cert="$tmp/cert.pem"

kubectl -n demo-traffic apply -f - <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata:
  name: tls-target
data:
  nginx.conf: |
    events {}
    http {
      server {
        listen 8443 ssl;
        ssl_certificate /cert/tls.crt;
        ssl_certificate_key /cert/tls.key;
        location = /k8shark-nightly-tls {
          return 201 "k8shark-nightly-tls-response";
        }
      }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: tls-target
spec:
  selector:
    matchLabels:
      app: tls-target
  template:
    metadata:
      labels:
        app: tls-target
    spec:
      automountServiceAccountToken: false
      containers:
        - name: nginx
          image: local/k8shark-front:nightly
          imagePullPolicy: Never
          command: [nginx, -c, /config/nginx.conf, -g, "daemon off;"]
          readinessProbe:
            tcpSocket:
              port: 8443
          volumeMounts:
            - {name: config, mountPath: /config, readOnly: true}
            - {name: cert, mountPath: /cert, readOnly: true}
      volumes:
        - name: config
          configMap:
            name: tls-target
        - name: cert
          secret:
            secretName: tls-target
YAML

kubectl -n demo-traffic rollout status deployment/tls-target --timeout=120s
node=$(kubectl -n demo-traffic get pod -l app=tls-target -o jsonpath='{.items[0].spec.nodeName}')
kubectl -n default port-forward --address 127.0.0.1 svc/k8shark-hub :8898 >"$tmp/hub.log" 2>&1 &
hub_pid=$!
kubectl -n demo-traffic port-forward --address 127.0.0.1 deploy/tls-target :8443 >"$tmp/target.log" 2>&1 &
target_pid=$!

forwarded_port() {
  local log=$1 pid=$2 port attempt
  for ((attempt=0; attempt<20; attempt++)); do
    port=$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) -> .*/\1/p' "$log")
    if [ -n "$port" ]; then
      printf '%s\n' "$port"
      return
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  cat "$log" >&2
  return 1
}

hub="http://127.0.0.1:$(forwarded_port "$tmp/hub.log" "$hub_pid")"
target="https://127.0.0.1:$(forwarded_port "$tmp/target.log" "$target_pid")"
path=/k8shark-nightly-tls
expected=k8shark-nightly-tls-response

workers() {
  curl --max-time 5 -fsS "$hub/api/workers"
}

entries() {
  curl --max-time 5 -fsSG --data-urlencode "filter=protocol == http and request.path == \"$path\"" \
    "$hub/api/entries"
}

echo "Waiting for TLS probes on $node ..."
for ((attempt=0; attempt<30; attempt++)); do
  if workers | jq -e --arg node "$node" \
    'any(.[]; .node == $node and .connected and .captureLive and .captureTls and (.capturePaused | not))' >/dev/null; then
    break
  fi
  sleep 3
done
if [ "$attempt" -eq 30 ]; then
  workers || true
  echo "FAIL: no connected worker reported active TLS capture on $node" >&2
  exit 1
fi

echo "Waiting for a paired HTTP entry from HTTPS-only traffic ..."
for ((attempt=0; attempt<30; attempt++)); do
  body=$(curl --max-time 5 -fsS --http1.1 --cacert "$tmp/cert.pem" "$target$path")
  if [ "$body" != "$expected" ]; then
    echo "FAIL: unexpected HTTPS fixture response" >&2
    exit 1
  fi
  # Capture status alone doesn't prove that a probe saw the request or reply.
  if entries | jq -e --arg node "$node" --arg path "$path" --arg body "$expected" \
    'any(.[]; .node == $node and .request.method == "GET" and .request.path == $path
      and .response.statusCode == 201 and .response.body == $body and (.pairing // "") == "")' >/dev/null; then
    echo "OK: captured the decrypted HTTPS request and response on $node"
    exit 0
  fi
  sleep 3
done
entries || true
workers || true
echo "FAIL: no paired, decrypted HTTP entry arrived at the hub" >&2
exit 1
