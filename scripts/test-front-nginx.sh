#!/bin/sh
# Exercise the production nginx template in a local container with a TLS fixture.
set -eu
cd "$(dirname "$0")/.."
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
cp build/nginx.conf.template build/front-hosts.sh "$fixture/"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=hub.test \
    -addext 'subjectAltName=DNS:hub.test' -keyout "$fixture/key.pem" \
    -out "$fixture/ca.pem" >/dev/null 2>&1
image=$(awk '$1 == "FROM" && $2 ~ /^nginx:/ {print $2}' build/front.Dockerfile)
test -n "$image"
docker run --rm --network none -v "$fixture:/test:ro" "$image" sh -eu -c '
    rm /etc/nginx/conf.d/default.conf
    long_service=k8shark-front.observability-infrastructure-team.svc.cluster.local
    export FRONT_SERVICE_HOSTS="k8shark-front.observe.svc $long_service"
    export FRONT_ALLOWED_HOSTS="observe.example.com network.example.com routes.example.com traffic.example.com default"
    export HUB_HOST=127.0.0.1 HUB_PORT=8443 HUB_SCHEME=https HUB_TLS_CA_FILE=/test/ca.pem HUB_TOKEN=fixture HUB_CAPTURE_TOKEN=fixture
    sh /test/front-hosts.sh
    cat > /etc/nginx/conf.d/backend.conf <<EOF_BACKEND
server {
    listen 8443 ssl;
    ssl_certificate /test/ca.pem;
    ssl_certificate_key /test/key.pem;
    access_log off;
    location / {
        if (\$http_authorization != "Bearer fixture") { return 401; }
        return 200 "hub";
    }
}
EOF_BACKEND
    render() {
        export HUB_TLS_SERVER_NAME="$1"
        envsubst "\${HUB_HOST} \${HUB_PORT} \${HUB_SCHEME} \${HUB_TLS_CA_FILE} \${HUB_TLS_SERVER_NAME} \${HUB_TOKEN} \${HUB_CAPTURE_TOKEN}" \
            < /test/nginx.conf.template > /etc/nginx/conf.d/default.conf
        nginx -t
    }
    request() {
        wget -qO- --header "Host: $1" "http://127.0.0.1$2"
    }
    render hub.test
    nginx
    for host in localhost:8899 "[::1]" k8shark-front.observe.svc "$long_service" \
        observe.example.com network.example.com routes.example.com traffic.example.com default; do
        test "$(request "$host" /api/explain-connection)" = hub
    done
    test "$(request localhost /api/entry/example/explanation)" = hub
    test "$(request localhost /api/coverage)" = hub
    expect_status() {
        output=$(request "$2" "$3" 2>&1) && exit 1
        printf "%s\n" "$output" | grep -q "HTTP/1.1 $1 "
    }
    expect_status 421 other.example.com /api/explain-connection
    expect_status 404 localhost /api/unknown
    render wrong.test
    nginx -s reload
    for attempt in 1 2 3; do
        if ! request localhost /api/explain-connection >/dev/null 2>&1; then break; fi
        sleep 1
    done
    expect_status 502 localhost /api/explain-connection
'
