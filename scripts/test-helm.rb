require "open3"
require "yaml"

def render(*overrides)
  Open3.capture3("helm", "template", "k8shark", "helm/k8shark", *overrides)
end

def chart(*overrides)
  output, errors, status = render(*overrides)
  abort errors unless status.success?
  YAML.load_stream(output).compact
end

def pod(documents, name)
  documents.find { |doc| doc.dig("metadata", "name") == name && doc.dig("spec", "template") }
           .fetch("spec").fetch("template").fetch("spec")
end

def check(condition, message)
  abort message unless condition
end

defaults = chart
check(!pod(defaults, "k8shark-worker").dig("containers", 0, "args").include?("--targeted-capture"),
      "default workers must capture without targeting")
check(pod(defaults, "k8shark-hub").dig("containers", 0, "args").none? { |arg| arg.start_with?("--capture-namespaces", "--capture-pod") },
      "default hub must not publish a capture scope")
label_targeted = chart("--set-string", "capture.target.podSelector=app=checkout")
check(pod(label_targeted, "k8shark-worker").dig("containers", 0, "args").include?("--targeted-capture"),
      "label-only targeted worker must require a hub scope")
check(pod(label_targeted, "k8shark-hub").dig("containers", 0, "args").include?("--capture-pod-selector=app=checkout"),
      "label-only targeted hub must receive its label selector")
targeted = chart("--set", "capture.target.namespaces={app,checkout},capture.target.podName=api-0")
check(pod(targeted, "k8shark-worker").dig("containers", 0, "args").include?("--targeted-capture"),
      "targeted worker must require a hub scope")
check((["--capture-namespaces=app,checkout", "--capture-pod=api-0"] -
       pod(targeted, "k8shark-hub").dig("containers", 0, "args")).empty?,
      "targeted hub must receive both selectors")
%w[worker.demo worker.tls.enabled worker.tls.goTLS cilium.hubble.enabled].each do |setting|
  _, errors, status = render("--set", "capture.target.podName=api-0,#{setting}=true")
  check(!status.success? && errors.include?("capture.target requires AF_PACKET alone"),
        "targeted capture must reject #{setting}")
end
%w[worker.demo worker.tls.enabled worker.tls.goTLS].each do |setting|
  [["--set-string", "false"], ["--set-string", "true"], ["--set", "1"]].each do |option, value|
    _, errors, status = render(option, "#{setting}=#{value}")
    check(!status.success? && errors.include?("#{setting} must be a boolean"),
          "#{setting} must reject #{option} #{value}")
  end
end

demo_worker = pod(chart("--set", "worker.demo=true"), "k8shark-worker")
check(demo_worker.dig("containers", 0, "args").include?("--demo"), "explicit demo mode must generate synthetic traffic")
[defaults, *%w[false null].map { |value|
  chart("--set", "worker.demo=#{value},worker.tls.enabled=#{value},worker.tls.goTLS=#{value}")
}].each do |documents|
  worker = pod(documents, "k8shark-worker")
  container = worker.fetch("containers").first
  check((container.fetch("args") & %w[--demo --enable-tls --enable-go-tls --proc-root=/host/proc]).empty?,
        "disabled demo and TLS must omit their worker flags")
  check(!worker["hostPID"] && !worker["volumes"] && !container["volumeMounts"] &&
        container.dig("securityContext", "seccompProfile", "type") == "RuntimeDefault" &&
        container.dig("securityContext", "capabilities", "add") == %w[NET_RAW NET_ADMIN],
        "disabled TLS must use AF_PACKET permissions without eBPF mounts")
end

tls_worker = pod(chart("--set", "worker.tls.enabled=true,worker.tls.goTLS=true"), "k8shark-worker")
tls_container = tls_worker.fetch("containers").first
check((%w[--enable-tls --enable-go-tls --proc-root=/host/proc] - tls_container.fetch("args")).empty?,
      "typed TLS options must render both flags and the host proc path")
check(tls_worker["hostPID"] && tls_container.dig("securityContext", "seccompProfile", "type") == "Unconfined" &&
      tls_container.dig("securityContext", "capabilities", "add") == %w[NET_RAW NET_ADMIN BPF PERFMON SYS_ADMIN SYS_RESOURCE SYS_PTRACE],
      "TLS capture must retain its pod permissions")
check(tls_worker.fetch("volumes").map { |volume| volume.fetch("name") } == %w[bpffs btf hostproc] &&
      tls_container.fetch("volumeMounts").map { |mount| mount.fetch("name") } == %w[bpffs btf hostproc],
      "TLS capture must mount the eBPF filesystems and host proc")
openssl_worker = pod(chart("--set", "worker.tls.enabled=true,worker.tls.goTLS=false"), "k8shark-worker")
check(openssl_worker.dig("containers", 0, "args").include?("--enable-tls") &&
      !openssl_worker.dig("containers", 0, "args").include?("--enable-go-tls"),
      "disabling goTLS must preserve OpenSSL capture")

memcached = chart("--set", "worker.memcachedPorts={11212,11213}")
worker_args = pod(memcached, "k8shark-worker").fetch("containers").first.fetch("args")
check(worker_args.include?("--memcached-ports=11212,11213"), "missing custom Memcached ports")
def ingress(documents, name)
  documents.find { |doc| doc["kind"] == "NetworkPolicy" && doc.dig("metadata", "name") == name }
           &.dig("spec", "ingress")
end

check(ingress(defaults, "k8shark-front") == [], "front policy must deny pod ingress by default")
worker_peer = { "podSelector" => { "matchLabels" => { "app.kubernetes.io/name" => "k8shark-worker" } } }
front_peer = { "podSelector" => { "matchLabels" => { "app.kubernetes.io/name" => "k8shark-front" } } }
check(ingress(defaults, "k8shark-hub").dig(0, "from") == [worker_peer, front_peer], "hub must only allow its worker and front")
prom_peer = { "namespaceSelector" => { "matchLabels" => { "kubernetes.io/metadata.name" => "monitoring" } } }
ingress_peer = { "podSelector" => { "matchLabels" => { "app" => "ingress" } } }
peers = chart("--set", "networkPolicy.hubExtraFrom[0].namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name=monitoring",
              "--set", "networkPolicy.frontExtraFrom[0].podSelector.matchLabels.app=ingress")
check(ingress(peers, "k8shark-hub").dig(0, "from") == [worker_peer, front_peer, prom_peer], "hub must append extra peers")
check(ingress(peers, "k8shark-front").dig(0, "from") == [ingress_peer], "front must allow only configured peers")

[80, 8080].each do |port|
  documents = chart("--set", "networkPolicy.frontExtraFrom[0].podSelector.matchLabels.app=ingress",
                    *(port == 80 ? [] : ["--set", "front.port=#{port}"]))
  front = pod(documents, "k8shark-front").dig("containers", 0)
  service = documents.find { |doc| doc["kind"] == "Service" && doc.dig("metadata", "name") == "k8shark-front" }
  check(service.dig("spec", "ports", 0) == { "name" => "http", "port" => port, "targetPort" => 80 },
        "the named front Service port must expose #{port} and target nginx on 80")
  check(front.dig("ports", 0, "containerPort") == 80 &&
        front.dig("readinessProbe", "httpGet", "port") == 80 &&
        front.dig("livenessProbe", "httpGet", "port") == 80 &&
        ingress(documents, "k8shark-front").dig(0, "ports", 0, "port") == 80,
        "front container, probes and NetworkPolicy must use the nginx listener port")
end

["hub.apiToken=read", "hub.apiToken=read,hub.workerToken=read,hub.adminToken=admin",
 "hub.apiToken=read,hub.workerToken=worker,hub.adminToken=worker"].each do |values|
  _, errors, status = render("--set-string", values)
  check(!status.success? && errors.include?("distinct hub.apiToken, hub.workerToken and hub.adminToken"), "chart must reject missing or reused roles")
end
chart("--set-string", "hub.apiToken=read", "--set", "hub.allowSharedToken=true")
auth = chart("--set-string", "hub.apiToken=read,hub.workerToken=worker,hub.adminToken=admin")
front_env = pod(auth, "k8shark-front").dig("containers", 0, "env")
check(front_env.find { |var| var["name"] == "HUB_CAPTURE_TOKEN" }&.dig("valueFrom", "secretKeyRef", "key") == "capture-token",
      "front must receive only the scoped capture credential")
check(front_env.none? { |var| %w[admin-token worker-token].include?(var.dig("valueFrom", "secretKeyRef", "key")) },
      "front must not receive the admin or worker token")
rotated = chart("--set-string", "hub.apiToken=read,hub.workerToken=worker,hub.adminToken=rotated")
%w[k8shark-hub k8shark-front k8shark-worker].each do |name|
  checksums = [auth, rotated].map do |docs|
    docs.find { |doc| doc.dig("metadata", "name") == name && doc.dig("spec", "template") }
        .dig("spec", "template", "metadata", "annotations", "k8shark.io/token-checksum")
  end
  check(checksums.none?(&:nil?) && checksums.uniq.size == 2, "token rotation must restart #{name}")
end

nginx = File.read("build/nginx.conf.template")
            .gsub("${HUB_TOKEN}", "fixture-read").gsub("${HUB_CAPTURE_TOKEN}", "fixture-capture")
check(nginx.match?(/location = \/ws \{/) && !nginx.match?(/location\s+\/ws\s/), "nginx must proxy only the dashboard WebSocket")
check(!nginx.match?(/location\s+\/api\/\s*\{[^}]*proxy_pass/m), "nginx must not proxy arbitrary API paths")
capture_proxy = nginx.split(/^    location /).find { |part| part.start_with?("~ ^/api/(capture/session/(start|stop)|workers/capture)$") }
check(capture_proxy&.include?('Authorization "Bearer fixture-capture"') &&
      capture_proxy.include?('$request_method != POST') && nginx.scan("fixture-capture").size == 1,
      "nginx must use the scoped credential only for the dashboard's capture POSTs")

hub = pod(defaults, "k8shark-hub")
container = hub.fetch("containers").first
check(container.fetch("args").none? { |arg| arg.start_with?("--export-file=") }, "file export should be opt-in")
check(hub.fetch("volumes", []).none? { |volume| volume["name"] == "export" }, "default hub must not allocate an export volume")

check(container.fetch("args").none? { |arg| arg.start_with?("--appsec-") }, "AppSec must be off by default")
check(container.fetch("env", []).none? { |var| var["name"] == "K8SHARK_APPSEC_API_KEY" }, "disabled AppSec must not read a Secret")
appsec = chart("--set", "crowdsec.appsec.enabled=true,crowdsec.appsec.apiKeySecret.name=mirror-key,crowdsec.appsec.apiKeySecret.key=value",
               "--set", "crowdsec.appsec.ratePerSecond=7,crowdsec.appsec.maxConcurrency=3,crowdsec.appsec.timeout=750ms,crowdsec.appsec.caSecretName=mirror-ca",
               "--set-string", 'crowdsec.appsec.url=https://appsec.crowdsec:7422/check,crowdsec.appsec.filter=dst.namespace == shop')
container = pod(appsec, "k8shark-hub").fetch("containers").first
args = ["--appsec-url=https://appsec.crowdsec:7422/check", "--appsec-ca-file=/etc/k8shark/appsec-ca/ca.crt",
        "--appsec-filter=dst.namespace == shop", "--appsec-header-allowlist=Accept,Content-Type,User-Agent",
        "--appsec-rate-per-second=7", "--appsec-max-concurrency=3", "--appsec-max-body-bytes=0", "--appsec-timeout=750ms"]
check(container.fetch("args").grep(/\A--appsec-/) == args, "AppSec arguments must preserve overrides without a key literal")
check(pod(appsec, "k8shark-hub").fetch("volumes").any? { |vol| vol.dig("secret", "secretName") == "mirror-ca" },
      "AppSec must mount the configured CA")
env = container.fetch("env").find { |var| var["name"] == "K8SHARK_APPSEC_API_KEY" }
check(env == { "name" => "K8SHARK_APPSEC_API_KEY", "valueFrom" => { "secretKeyRef" => { "name" => "mirror-key", "key" => "value" } } },
      "AppSec must use the existing Secret through a hub environment variable")
_, errors, status = render("--set", "crowdsec.appsec.enabled=true")
check(!status.success? && errors.include?("crowdsec.appsec.apiKeySecret.name is required"), "enabled AppSec without a key Secret should fail rendering")
insecure_appsec = "crowdsec.appsec.enabled=true,crowdsec.appsec.apiKeySecret.name=mirror-key,crowdsec.appsec.url=http://appsec:7422"
_, errors, status = render("--set", insecure_appsec)
check(!status.success? && errors.include?("requires HTTPS"), "AppSec must reject plaintext by default")
insecure_args = pod(chart("--set", "#{insecure_appsec},crowdsec.appsec.allowInsecureHTTP=true"), "k8shark-hub").dig("containers", 0, "args")
check(insecure_args.include?("--appsec-allow-insecure-http"), "explicit insecure AppSec opt-in must reach the hub")

path = "/var/lib/k8shark/export/entries.jsonl"
hub = pod(chart("--set-string", "hub.export.file=#{path}",
                "--set", "hub.tls.enabled=true,hub.tls.secretName=hub-cert",
                "--set", "cilium.hubble.enabled=true,cilium.hubble.tls.enabled=true,cilium.hubble.tls.secretName=relay-cert"),
          "k8shark-hub")
container = hub.fetch("containers").first
check(container.fetch("args").include?("--export-file=#{path}"), "missing file export argument")
check(container.dig("securityContext", "readOnlyRootFilesystem"), "file export must not make the root filesystem writable")
check(hub.dig("securityContext", "fsGroup") == hub.dig("securityContext", "runAsUser"), "export volume must be writable by the non-root hub")
mounts = container.fetch("volumeMounts").to_h { |mount| [mount.fetch("name"), mount] }
check(mounts.fetch("export")["mountPath"] == File.dirname(path) && !mounts.fetch("export")["readOnly"], "missing writable export mount")
check(mounts.fetch("tls")["readOnly"] && mounts.fetch("hubble-tls")["readOnly"], "file export must preserve both TLS mounts")
check(hub.fetch("volumes").any? { |volume| volume == { "name" => "export", "emptyDir" => {} } }, "missing export emptyDir")

_, errors, status = render("--set-string", "hub.export.file=/entries.jsonl")
check(!status.success? && errors.include?("hub.export.file must be a file directly under"), "unsafe export path should fail rendering")

worker_args = ->(documents) { pod(documents, "k8shark-worker").fetch("containers").first.fetch("args") }
worker = pod(defaults, "k8shark-worker")
check(!worker.key?("priorityClassName") && worker["terminationGracePeriodSeconds"] == 10, "unexpected worker scheduling defaults")
hub_priority = chart("--set", "priorityClassName=hub-priority")
check(pod(hub_priority, "k8shark-hub")["priorityClassName"] == "hub-priority", "missing hub priority class")
check(!pod(hub_priority, "k8shark-worker").key?("priorityClassName"), "hub priority class must not affect workers")
custom = chart("--set", "worker.priorityClassName=system-node-critical,worker.terminationGracePeriodSeconds=0")
worker = pod(custom, "k8shark-worker")
check(worker["priorityClassName"] == "system-node-critical" && worker["terminationGracePeriodSeconds"] == 0, "missing worker overrides")
check(!pod(custom, "k8shark-hub").key?("priorityClassName"), "worker priority class must not affect the hub")

check(worker_args.call(defaults).none? { |arg| arg.include?("-budget-bytes") }, "default budgets belong to the binary")
budgets = worker_args.call(chart("--set", "worker.budgets.pendingBytes=16777216,worker.budgets.queueBytes=67108864"))
check(budgets.include?("--pending-budget-bytes=16777216") && budgets.include?("--queue-budget-bytes=67108864"),
      "worker budgets must render as plain integers")

capture_args = lambda do |*overrides|
  worker_args.call(chart(*overrides)).grep(/\A--(capture-|raw-bytes|body-bytes)/)
end
check(capture_args.call == ["--raw-bytes=512"], "default capture must stay full with 512 raw bytes")
check(capture_args.call("--set", "worker.capture.captureBodies=true,worker.capture.rawBytes=0").empty?,
      "full profile leaves the binary defaults alone")
check(capture_args.call("--set", "worker.capture.captureBodies=false,worker.capture.rawBytes=-1") == ["--capture-bodies=false", "--raw-bytes=-1"],
      "full profile keeps explicit capture options")
check(capture_args.call("--set", "worker.capture.profile=metadata") == ["--capture-profile=metadata"],
      "metadata profile must not be overridden by chart defaults")
overrides = capture_args.call("--set", "worker.capture.profile=metadata,worker.capture.captureBodies=true,worker.capture.rawBytes=256,worker.capture.headers=all")
check(overrides == ["--capture-profile=metadata", "--capture-bodies=true", "--capture-headers=all", "--raw-bytes=256"],
      "explicit options must override the metadata profile")
check(capture_args.call("--set", "worker.capture.profile=metadata,worker.capture.captureBodies=false") ==
      ["--capture-profile=metadata", "--capture-bodies=false"],
      "metadata profile must keep an explicit captureBodies=false flag")
# A quoted captureBodies (--set-string ...=false or a YAML "false") is a
# string, not a boolean: it must fail rendering instead of being treated as
# unset, which would silently leave body capture enabled under the full
# profile.
[["full", ""], ["metadata", "worker.capture.profile=metadata,"]].each do |profile, prefix|
  ["false", "true"].each do |value|
    _, errors, status = render("--set-string", "#{prefix}worker.capture.captureBodies=#{value}")
    check(!status.success? && errors.include?("worker.capture.captureBodies must be"),
          "quoted captureBodies=#{value} must fail rendering under the #{profile} profile")
  end
end
# An explicit null must behave like the chart default under both profiles.
check(capture_args.call("--set", "worker.capture.captureBodies=null") == ["--raw-bytes=512"],
      "explicit null captureBodies must match the full profile default")
check(capture_args.call("--set", "worker.capture.profile=metadata,worker.capture.captureBodies=null") == ["--capture-profile=metadata"],
      "explicit null captureBodies must match the metadata profile default")
_, errors, status = render("--set", "worker.capture.profile=tiny")
check(!status.success? && errors.include?("worker.capture.profile must be full or metadata"), "unknown profile should fail rendering")

%w[full metadata].each do |profile|
  profile_setting = "worker.capture.profile=#{profile}"
  {
    "null" => profile == "full" ? ["--raw-bytes=512"] : [],
    "-1" => ["--raw-bytes=-1"],
    "0" => profile == "full" ? [] : ["--raw-bytes=0"],
    "256" => ["--raw-bytes=256"]
  }.each do |value, expected|
    args = capture_args.call("--set", "#{profile_setting},worker.capture.rawBytes=#{value}")
    check(args.grep(/\A--raw-bytes=/) == expected, "#{profile} rawBytes=#{value} must preserve its capture behavior")
  end

  %w[-9223372036854775808 +256 9223372036854775807].each do |value|
    args = capture_args.call("--set", profile_setting, "--set-string", "worker.capture.rawBytes=#{value}")
    check(args.grep(/\A--raw-bytes=/) == ["--raw-bytes=#{Integer(value, 10)}"],
          "#{profile} must accept decimal rawBytes string #{value}")
  end

  [
    ["--set-string", "off"],
    ["--set-json", "1.5"],
    ["--set", "true"],
    ["--set-string", "9223372036854775808"],
    ["--set-string", "-9223372036854775809"]
  ].each do |option, value|
    _, errors, status = render("--set", profile_setting, option, "worker.capture.rawBytes=#{value}")
    check(!status.success? && errors.include?("worker.capture.rawBytes must be null or a signed 64-bit decimal integer"),
          "#{profile} must reject rawBytes=#{value}")
  end
end

json = chart("--set", "logFormat=json")
%w[k8shark-hub k8shark-worker].each do |name|
  default_args = pod(defaults, name).fetch("containers").first.fetch("args")
  check(default_args.none? { |arg| arg.start_with?("--log-format=") }, "#{name} should leave the default text format to the binary")
  json_args = pod(json, name).fetch("containers").first.fetch("args")
  check(json_args.include?("--log-format=json"), "#{name} is missing the JSON log format flag")
end
_, errors, status = render("--set", "logFormat=yaml")
check(!status.success? && errors.include?("logFormat must be text or json"), "invalid log format should fail rendering")

def isolation_rules(documents)
  documents.find { |doc| doc["kind"] == "ClusterRole" }.fetch("rules").select do |rule|
    (rule.fetch("resources") & %w[ingresses ingressroutes ingressroutetcps]).any?
  end
end

check(isolation_rules(defaults).empty?, "default chart must not grant ingress RBAC")
check(defaults.none? { |doc| doc["kind"] == "PrometheusRule" }, "default chart must not create PrometheusRule")
check(pod(defaults, "k8shark-hub").fetch("containers").first.fetch("args").none? { |arg| arg.start_with?("--isolation", "--hubble-always-on") },
      "namespace tracking and always-on Hubble must be opt-in")

isolation = chart("--set", "isolation.enabled=true,cilium.hubble.enabled=true,cilium.hubble.alwaysOn=true,isolation.ingress.namespace=edge",
                  "--set-string", "isolation.allowedNamespaces[0]=src:edge",
                  "--set-string", "isolation.allowedPairs[0]=shop->platform")
args = pod(isolation, "k8shark-hub").fetch("containers").first.fetch("args")
%w[--isolation --hubble-always-on --isolation-ingress-namespace=edge --isolation-allowed-namespace=src:edge --isolation-allowed-pair=shop->platform].each do |arg|
  check(args.include?(arg), "missing #{arg}")
end
rules = isolation_rules(isolation)
check(rules.map { |r| r.fetch("resources") }.flatten.sort == %w[ingresses ingressroutes ingressroutetcps], "missing ingress RBAC")
check(rules.all? { |r| r["verbs"] == %w[get list] }, "ingress RBAC must be read only")
check(isolation.none? { |doc| doc["kind"] == "PrometheusRule" }, "alerts should be opt-in")
check(isolation_rules(chart("--set", "isolation.enabled=true,isolation.ingress.hostsFromIngress=false,isolation.ingress.hostsFromIngressRoute=false")).empty?,
      "disabled inventory sources must not grant RBAC")

def event_rules(documents)
  documents.find { |doc| doc["kind"] == "ClusterRole" }.fetch("rules").select do |rule|
    rule.fetch("resources").include?("events")
  end
end

check(event_rules(defaults).empty?, "default chart must not grant events RBAC")
check(pod(defaults, "k8shark-hub").fetch("containers").first.fetch("args").none? { |arg| arg == "--change-timeline" },
      "change timeline must be opt-in")
changes = chart("--set", "changes.enabled=true")
check(event_rules(changes).map { |r| [r.fetch("apiGroups"), r.fetch("resources"), r.fetch("verbs")] } == [[[""], ["events"], ["list"]]],
      "change timeline must grant list on core events only")
check(pod(changes, "k8shark-hub").fetch("containers").first.fetch("args").include?("--change-timeline"),
      "changes.enabled must pass --change-timeline")

_, errors, status = render("--set", "isolation.enabled=true,isolation.alerts.enabled=true")
check(!status.success? && errors.include?("PrometheusRule CRD"), "alerts require the PrometheusRule CRD")
alerts = chart("--set", "isolation.enabled=true,isolation.alerts.enabled=true", "--api-versions", "monitoring.coreos.com/v1/PrometheusRule")
prom_rules = alerts.find { |doc| doc["kind"] == "PrometheusRule" }.dig("spec", "groups", 0, "rules")
check(prom_rules.map { |r| r["alert"] } == %w[K8sharkUnexpectedNamespaceCrossing K8sharkIngressHairpin], "missing isolation alerts")
check(prom_rules.all? { |r| r["for"] == "1m" && r["expr"].include?("src_namespace, dst_namespace") && r["annotations"]["summary"].include?("{{ $labels.dst_namespace }}") },
      "alerts must retain the namespaces and have a hold time")

# Connection explanations list EndpointSlices in the *target* namespace, so the
# grant must come from the cluster-wide enrichment ClusterRole bound to the hub
# ServiceAccount — never from the release-namespaced capture-session Role.
def endpointslice_rules(rules)
  (rules || []).select { |r| r.fetch("apiGroups") == ["discovery.k8s.io"] && r.fetch("resources").include?("endpointslices") }
end

[defaults, chart("--set", "capture.onDemand.enabled=true")].each do |docs|
  role = docs.find { |doc| doc["kind"] == "ClusterRole" }
  eps = endpointslice_rules(role.fetch("rules"))
  check(eps.size == 1 && eps.first.fetch("resources") == ["endpointslices"] && eps.first.fetch("verbs") == ["list"],
        "enrichment ClusterRole must grant list-only EndpointSlices")
  binding = docs.find { |doc| doc["kind"] == "ClusterRoleBinding" && doc.dig("roleRef", "name") == role.dig("metadata", "name") }
  check(binding && binding.dig("roleRef", "kind") == "ClusterRole" &&
        binding.fetch("subjects").any? { |s| s["kind"] == "ServiceAccount" && s["name"] == "k8shark-hub" },
        "EndpointSlice ClusterRole must be bound cluster-wide to the hub ServiceAccount")
  check(docs.select { |doc| doc["kind"] == "Role" }.all? { |r| endpointslice_rules(r["rules"]).empty? },
        "EndpointSlice RBAC must not live in a namespaced Role")
end

front_tls = pod(chart("--namespace", "observe",
                     "--set", "hub.tls.enabled=true,hub.tls.secretName=hub-cert,front.upstreamTLS.caSecretName=front-ca",
                     "--set", "front.allowedHosts[0]=observe.example.com,front.upstreamTLS.serverName=hub.example.com"),
                "k8shark-front")
front_container = front_tls.fetch("containers").first
front_env = front_container.fetch("env").to_h { |item| [item.fetch("name"), item["value"]] }
check(front_env["FRONT_ALLOWED_HOSTS"] == "observe.example.com", "front must allow the configured ingress host")
check(front_env.fetch("FRONT_SERVICE_HOSTS").split.include?("k8shark-front.observe.svc"), "front must allow its Service DNS name")
check(front_env["HUB_TLS_SERVER_NAME"] == "hub.example.com", "front must verify the configured hub identity")
check(front_tls.fetch("volumes").first.fetch("secret") ==
      { "secretName" => "front-ca", "items" => [{ "key" => "ca.crt", "path" => "ca.crt" }] },
      "front must project only the designated CA")
%w[readinessProbe livenessProbe].each do |probe|
  check(front_container.dig(probe, "httpGet", "httpHeaders") == [{ "name" => "Host", "value" => "localhost" }],
        "front #{probe} must use a permitted host")
end
_, errors, status = render("--set", "front.allowedHosts[0]=*.example.com")
check(!status.success? && errors.include?("literal DNS names"), "front must reject wildcard hostname configuration")
default_ca_front = pod(chart("--set", "hub.tls.enabled=true,hub.tls.secretName=hub-cert"), "k8shark-front")
check(default_ca_front.dig("volumes", 0, "secret", "secretName") == "hub-cert",
      "front must use the hub CA by default")
standalone = YAML.load_stream(File.read("deploy/k8shark.yaml")).compact
standalone_worker = pod(standalone, "k8shark-worker")
chart_af_packet_worker = pod(defaults, "k8shark-worker")
check(standalone_worker.dig("containers", 0, "securityContext") ==
      chart_af_packet_worker.dig("containers", 0, "securityContext"),
      "standalone AF_PACKET worker security context must match Helm")
check(!standalone_worker["hostPID"] && !standalone_worker["volumes"],
      "standalone AF_PACKET worker must omit host PID and eBPF mounts")

# Security-sensitive booleans must not use YAML/template truthiness.
%w[full metadata].each do |profile|
  [nil, "null", "true", "false"].each do |value|
    options = ["--set", "worker.capture.profile=#{profile}"]
    options += ["--set", "worker.capture.redactHeaders=#{value}"] if value
    args = pod(chart(*options), "k8shark-worker").dig("containers", 0, "args")
    check(args.include?("--redact-headers=false") == (value == "false"),
          "redactHeaders #{value.inspect} must preserve the secure default for #{profile}")
  end
  [["--set-string", ""], ["--set", "0"], ["--set-string", "false"], ["--set-string", "true"]].each do |flag, value|
    _, errors, status = render("--set", "worker.capture.profile=#{profile}", flag, "worker.capture.redactHeaders=#{value}")
    check(!status.success? && errors.include?("worker.capture.redactHeaders must be a boolean or null"),
          "redactHeaders #{value.inspect} must be rejected for #{profile}")
  end
end

[false, true].each do |tls|
  [nil, "null", "false", "true"].each do |value|
    options = ["--set", "worker.tls.enabled=#{tls}"]
    options += ["--set", "worker.tls.debugfs=#{value}"] if value
    spec = pod(chart(*options), "k8shark-worker")
    mounts = spec.dig("containers", 0, "volumeMounts") || []
    volumes = spec["volumes"] || []
    expected = tls && value == "true"
    check(mounts.any? { |mount| mount["name"] == "debugfs" } == expected &&
          volumes.any? { |volume| volume["name"] == "debugfs" } == expected,
          "debugfs mount and volume must require TLS and explicit true (#{tls}, #{value.inspect})")
  end
  [["--set-string", "false"], ["--set-string", "true"], ["--set-string", ""], ["--set", "0"]].each do |flag, value|
    _, errors, status = render("--set", "worker.tls.enabled=#{tls}", flag, "worker.tls.debugfs=#{value}")
    check(!status.success? && errors.include?("worker.tls.debugfs must be a boolean or null"),
          "debugfs #{value.inspect} must be rejected with TLS #{tls}")
  end
end
