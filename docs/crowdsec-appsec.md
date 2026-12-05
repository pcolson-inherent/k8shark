# CrowdSec AppSec mirroring

k8shark can send a copy of reconstructed HTTP requests to a trusted CrowdSec AppSec endpoint. The hub is **not** in the request path: it never blocks traffic, serves a captcha/challenge, calls the CrowdSec decisions API, or deploys a bouncer. The `appsec` verdict on an entry is what AppSec reported, not an action that k8shark took. Blocking east-west traffic requires an inline proxy with a bouncer.

## Configure CrowdSec first

1. Enable the [AppSec acquisition datasource](https://docs.crowdsec.net/docs/log_processor/data_sources/appsec/) and make its configured listener reachable only from authorized components. The AppSec default is `127.0.0.1:7422` at `/`, distinct from the CrowdSec Local API. Use a private HTTPS endpoint: the listener receives both the bouncer key and captured traffic.
2. Before enabling the mirror, configure a [notification-only profile](https://docs.crowdsec.net/docs/local_api/profiles/format/) on the **Local API**, ahead of *every* decision-making profile (for example first in `profiles.yaml.local`). **Replace the example CIDRs with all your cluster's pod and service CIDRs**, including IPv6 in dual-stack clusters. Configure the referenced notification plugin first. This example suppresses decisions for all IP-scoped alerts from those CIDRs, not just AppSec alerts.

   ```yaml
   name: kubernetes_internal_notify_only
   filters:
     - >-
       Alert.GetScope() == "Ip" &&
       (IpInRange(Alert.GetValue(), "10.244.0.0/16") ||
        IpInRange(Alert.GetValue(), "10.96.0.0/12") ||
        IpInRange(Alert.GetValue(), "fd00:244::/48") ||
        IpInRange(Alert.GetValue(), "fd00:96::/112"))
   notifications:
     - slack_default
   on_success: break
   ```

   There is deliberately no `decisions` section. A firewall bouncer on the nodes could otherwise ban a pod IP and cut legitimate internal traffic, even though k8shark ignores AppSec's verdict. The profile does not remove existing decisions; ensure your other decision sources or custom Range-scoped scenarios cannot ban internal ranges either. Verify the profile and notification behavior on a test deployment before enabling the mirror.
3. Use `cscli bouncers add k8shark-mirror` on the CrowdSec Local API host and put the generated key in an existing Kubernetes Secret in the k8shark release namespace. Enable the mirror with values such as:

   ```yaml
   crowdsec:
     appsec:
       enabled: true
       url: https://crowdsec-appsec-service.crowdsec:7422
       apiKeySecret:
         name: k8shark-appsec
         key: api-key
       filter: 'protocol == http and src.ip == "10.244.0.0/16" and dst.ip == "10.244.0.0/16"'
       ratePerSecond: 10
       maxConcurrency: 4
       maxBodyBytes: 0
       timeout: 2s
   ```

   Adjust the Service URL and filter to your cluster. The default filter is `protocol == http` and is **not** limited to pod-to-pod traffic. Set a source and destination scope appropriate for your network. Without Helm, use `k8shark hub --appsec-url …` and provide `K8SHARK_APPSEC_API_KEY` through the environment or `--appsec-api-key-file` through a mounted file. There is no key flag accepting a literal.

   HTTPS verifies the certificate and hostname. For a private CA, set `caSecretName`
   to an existing Secret in the release namespace containing `ca.crt` (CLI:
   `--appsec-ca-file`). For upgrading a plaintext listener, migrate to HTTPS
   or explicitly set `allowInsecureHTTP: true` (`--appsec-allow-insecure-http`)
   only on a trusted network; the hub warns that traffic and the key are sent in cleartext.

## Wire protocol and data handling

- The [WAF/bouncer protocol](https://docs.crowdsec.net/docs/appsec/protocol/) sends a `GET` with no body or a `POST` with the captured body preview to the configured endpoint. Original request metadata is in `X-Crowdsec-Appsec-{Ip,Uri,Host,Verb,User-Agent,Http-Version}`, with the captured source IP (not `X-Forwarded-For`), captured path and query, and HTTP version as `10` or `11` when known. `X-Crowdsec-Appsec-Api-Key` holds the bouncer key validated by CrowdSec against the Local API. k8shark does not supply the optional [transaction ID](https://github.com/crowdsecurity/crowdsec/blob/master/pkg/appsec/request.go); CrowdSec generates one. Recaptured AppSec checks to the configured host and path are skipped to prevent a feedback loop.
- The default AppSec response is `200` with `{"action":"allow"}`, or `403` with `action` (`ban`, `captcha`, or [`challenge`](https://docs.crowdsec.net/docs/appsec/bot_detection/challenge_protocol/)) and `http_status` (the proposed end-user status). Challenge envelopes can also carry `user_body_content`, `user_headers`, and `user_cookies`; k8shark ignores these. The entry's `httpStatus` is the actual AppSec endpoint response status, not `http_status` and not the original pod's response. Authentication (`401`), engine (`5xx`), timeouts, and malformed responses appear as `error`; unknown action names are classified as `other`.
- [Out-of-band rules](https://docs.crowdsec.net/docs/appsec/configuration/#outofband_rules) run asynchronously in CrowdSec and can generate events and [alerts](https://docs.crowdsec.net/docs/appsec/request_lifecycle/) even if the caller ignores the verdict. The mirror only sees the immediate verdict, so `allow` does not mean no out-of-band match. Watch CrowdSec's `cs_appsec_outofband_dropped_total` when sizing the mirror. CrowdSec defaults to a 10 MB engine body limit, a 1 s body-read timeout and a 200 ms auth timeout; the hub uses its own shorter body cap and independent timeout.
- The mirror sends the captured URI and metadata, not raw packets. It sends no body by default and copies only `Accept`, `Content-Type`, and `User-Agent` from captured headers. Explicitly widen `headerAllowlist` (CLI: `--appsec-header-allowlist`) or set `maxBodyBytes` above zero only after approving that data; `headerAllowlist: []` omits all original headers. Framing, hop-by-hop, and AppSec protocol headers cannot be copied. Keep worker header/query redaction on: unrecognized query values and opted-in body previews can still contain secrets. Bodies may be decoded or truncated, so this is not a byte-for-byte replay.
- The `worker.capture.profile=metadata` profile also omits bodies and captures only essential headers. If an approved detector needs more, enable the relevant worker overrides (`captureBodies` or `headers: all`) or use `full`; the hub's mirror limits still apply.

## Operate the mirror

Only reconstructed HTTP/1.x traffic (plaintext, or decrypted by supported OpenSSL/BoringSSL uprobes) is eligible. The mirror receives traffic **only while worker capture runs**; it does not start or keep on-demand capture sessions alive after expiry or idle stop. The hub does not wait for AppSec: a full queue drops new candidates, and no verdict is produced for unchecked entries.

The mirror excludes traffic to its configured IP or recently resolved/dialed
IP and port, even if a proxy rewrites paths, hosts or headers. The original
host/path and AppSec marker check stays in place. If capture sees a separate
proxy-to-backend leg at a different destination, exclude it explicitly in the
IFL filter.

Use `GET /api/appsec` for enabled state, endpoint and the last check error.
In `/metrics`, `k8shark_hub_appsec_dropped_total` counts in-scope HTTP requests
dropped by a full queue, `k8shark_hub_appsec_out_of_scope_total` counts IFL
exclusions before queueing, and `k8shark_hub_appsec_loop_dropped_total` counts
loop exclusions. The `mirrored`, `errors` and `verdicts` counters track actual
checks. Filter retained verdicts with `appsec.action == ban` or
`appsec.action in (ban, captcha)`. A live filter may add newly matching updates;
reapply it to remove entries that no longer match after a verdict.
