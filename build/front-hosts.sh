#!/bin/sh
set -eu
set -f

# Emit literal map keys only. nginx map matches literal strings case-insensitively.
{
    printf '%s\n' 'localhost 1;' '127.0.0.1 1;' '[::1] 1;' 'k8shark-front 1;'
    hosts=$(for host in ${FRONT_SERVICE_HOSTS:-} ${FRONT_ALLOWED_HOSTS:-}; do
        if ! printf '%s\n' "$host" | LC_ALL=C grep -Exq '[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*'; then
            echo 'Invalid front hostname; configure literal DNS names' >&2
            exit 1
        fi
        case "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')" in
            localhost|127.0.0.1|k8shark-front) continue ;;
        esac
        printf '\\%s 1;\n' "$host"
    done)
    printf '%s\n' "$hosts" | LC_ALL=C sort -fu
} > /etc/nginx/conf.d/front-hosts.inc
