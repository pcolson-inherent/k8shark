package cli

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pablocolson/k8shark/internal/config"
	"github.com/pablocolson/k8shark/internal/hub"
	"github.com/spf13/cobra"
)

func hubCmd() *cobra.Command {
	var port int
	var uiDir string
	var apiToken string
	var workerToken string
	var adminToken string
	var bufferSize int
	var bufferBytes int64
	var allowOrigins []string
	var tlsCert, tlsKey string
	var exportFile, exportWebhook string
	var exportFileMaxBytes int64
	var exportWebhookInterval time.Duration
	var onDemandCapture bool
	var captureNamespace, captureDaemonSet string
	var captureDefaultDuration, captureMaxDuration, captureIdleTimeout time.Duration
	var hubble hub.HubbleOptions
	var captureNamespaces []string
	var capturePod, capturePodSelector string
	var appSec hub.AppSecOptions
	var isolation hub.IsolationOptions
	var changeTimeline bool
	cmd := &cobra.Command{
		Use:   "hub",
		Short: "Run the hub server (aggregates worker traffic, serves the API)",
		Long: "Runs the central hub that receives entries from workers and streams\n" +
			"them to front-end clients. This is what the hub container runs.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if bufferSize < 0 || bufferBytes < 0 {
				return fmt.Errorf("--buffer and --buffer-bytes must be non-negative")
			}
			if onDemandCapture && (captureDefaultDuration < time.Second || captureMaxDuration < time.Second || captureDefaultDuration > captureMaxDuration) {
				return fmt.Errorf("capture durations must be at least 1s and default must not exceed maximum")
			}
			if apiToken == "" {
				apiToken = os.Getenv("K8SHARK_API_TOKEN")
			}
			if workerToken == "" {
				workerToken = os.Getenv("K8SHARK_WORKER_TOKEN")
			}
			if adminToken == "" {
				adminToken = os.Getenv("K8SHARK_ADMIN_TOKEN")
			}
			if (tlsCert == "") != (tlsKey == "") {
				return fmt.Errorf("--tls-cert and --tls-key must be set together")
			}
			if hubble.AlwaysOn && hubble.Relay == "" {
				return fmt.Errorf("--hubble-always-on requires --hubble-relay")
			}
			if err := isolation.Validate(); err != nil {
				return err
			}
			s := hub.New(log, hub.Options{
				UIDir:                  uiDir,
				APIToken:               apiToken,
				WorkerToken:            workerToken,
				AdminToken:             adminToken,
				BufferSize:             bufferSize,
				BufferBytes:            bufferBytes,
				AllowedOrigins:         allowOrigins,
				TLSCert:                tlsCert,
				TLSKey:                 tlsKey,
				ExportFile:             exportFile,
				ExportFileMaxBytes:     exportFileMaxBytes,
				ExportWebhook:          exportWebhook,
				ExportWebhookInterval:  exportWebhookInterval,
				OnDemandCapture:        onDemandCapture,
				CaptureNamespace:       captureNamespace,
				CaptureDaemonSet:       captureDaemonSet,
				CaptureDefaultDuration: captureDefaultDuration,
				CaptureMaxDuration:     captureMaxDuration,
				CaptureIdleTimeout:     captureIdleTimeout,
				Hubble:                 hubble,
				CaptureNamespaces:      captureNamespaces,
				CapturePod:             capturePod,
				CapturePodSelector:     capturePodSelector,
				AppSec:                 appSec,
				Isolation:              isolation,
				ChangeTimeline:         changeTimeline,
			})
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return s.Run(ctx, fmt.Sprintf(":%d", port))
		},
	}
	cmd.Flags().StringSliceVar(&captureNamespaces, "capture-namespaces", nil, "target pod namespaces (comma-separated exact names)")
	cmd.Flags().StringVar(&capturePodSelector, "capture-pod-selector", "", "Kubernetes pod label selector, intersected with other capture selectors")
	cmd.Flags().StringVar(&capturePod, "capture-pod", "", "target exact pod name, intersected with capture-namespaces when set")
	cmd.Flags().IntVar(&port, "port", config.DefaultHubPort, "listen port")
	cmd.Flags().StringVar(&uiDir, "serve-ui", "", "serve a built front from this directory (local dev)")
	cmd.Flags().StringVar(&apiToken, "api-token", "", "require this bearer token on /api and WebSocket endpoints (default $K8SHARK_API_TOKEN; empty disables auth)")
	cmd.Flags().StringVar(&workerToken, "worker-token", "", "distinct bearer token required on /ws/worker (default $K8SHARK_WORKER_TOKEN; empty falls back to the API token)")
	cmd.Flags().StringVar(&adminToken, "admin-token", "", "distinct bearer token required on mutating /api calls, also grants reads (default $K8SHARK_ADMIN_TOKEN; empty falls back to the API token)")
	cmd.Flags().IntVar(&bufferSize, "buffer", 0, "in-memory entry buffer size (0 = default 10000)")
	cmd.Flags().Int64Var(&bufferBytes, "buffer-bytes", 0, "serialized history byte budget (0 = default 64MiB)")
	cmd.Flags().StringArrayVar(&allowOrigins, "allow-origin", nil, "exact extra browser Origin allowed on the API and WebSockets, repeatable (default: same-origin only)")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "PEM certificate file; with --tls-key, serve HTTPS/wss instead of plain HTTP")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "PEM private key file for --tls-cert")
	cmd.Flags().StringVar(&exportFile, "export-file", "", "also append each entry as JSONL to this file (rotates by size)")
	cmd.Flags().Int64Var(&exportFileMaxBytes, "export-file-max-bytes", 0, "rotate the export file past this size (0 = default)")
	cmd.Flags().StringVar(&exportWebhook, "export-webhook", "", "POST batches of entries to this HTTPS URL (HTTP allowed only on literal loopback; redirects refused)")
	cmd.Flags().DurationVar(&exportWebhookInterval, "export-webhook-interval", 0, "flush a partial webhook batch after this long (0 = default)")
	cmd.Flags().BoolVar(&onDemandCapture, "on-demand-capture", false, "manage worker DaemonSet as expiring on-demand capture sessions")
	cmd.Flags().StringVar(&captureNamespace, "capture-namespace", "", "namespace containing the worker DaemonSet (default $POD_NAMESPACE)")
	cmd.Flags().StringVar(&captureDaemonSet, "capture-daemonset", "k8shark-worker", "worker DaemonSet to manage when on-demand capture is enabled")
	cmd.Flags().DurationVar(&captureDefaultDuration, "capture-default-duration", 15*time.Minute, "default on-demand capture session duration")
	cmd.Flags().DurationVar(&captureMaxDuration, "capture-max-duration", time.Hour, "maximum on-demand capture session duration")
	cmd.Flags().StringVar(&hubble.Relay, "hubble-relay", "", "stream Cilium policy verdicts from this hubble-relay host:port (e.g. hubble-relay.kube-system.svc:80); empty disables")
	cmd.Flags().BoolVar(&hubble.AlwaysOn, "hubble-always-on", false, "stream policy verdicts even when there are no viewers")
	cmd.Flags().BoolVar(&hubble.TLS, "hubble-tls", false, "connect to hubble-relay over TLS (plaintext h2c otherwise)")
	cmd.Flags().StringVar(&hubble.CAFile, "hubble-tls-ca", "", "CA bundle verifying hubble-relay's certificate (default: system roots)")
	cmd.Flags().StringVar(&hubble.CertFile, "hubble-tls-cert", "", "client certificate for hubble-relay mTLS")
	cmd.Flags().StringVar(&hubble.KeyFile, "hubble-tls-key", "", "client key for hubble-relay mTLS")
	cmd.Flags().StringVar(&hubble.ServerName, "hubble-tls-server-name", "", "TLS server name expected from hubble-relay (e.g. *.hubble-relay.cilium.io)")
	cmd.Flags().StringVar(&appSec.URL, "appsec-url", "", "mirror matching HTTP requests to this CrowdSec AppSec endpoint; empty disables")
	cmd.Flags().StringVar(&appSec.APIKeyFile, "appsec-api-key-file", "", "read the AppSec bouncer key from this file instead of $K8SHARK_APPSEC_API_KEY")
	cmd.Flags().StringVar(&appSec.CAFile, "appsec-ca-file", "", "PEM CA bundle for verification of the AppSec HTTPS endpoint")
	cmd.Flags().BoolVar(&appSec.AllowInsecureHTTP, "appsec-allow-insecure-http", false, "permit plaintext AppSec HTTP on a trusted network")
	cmd.Flags().StringSliceVar(&appSec.HeaderAllowlist, "appsec-header-allowlist", nil, "captured headers to mirror (default Accept, Content-Type, User-Agent)")
	cmd.Flags().StringVar(&appSec.Filter, "appsec-filter", "protocol == http", "IFL predicate selecting HTTP requests to mirror to AppSec")
	cmd.Flags().IntVar(&appSec.RatePerSecond, "appsec-rate-per-second", 10, "maximum AppSec checks per second")
	cmd.Flags().IntVar(&appSec.MaxConcurrency, "appsec-max-concurrency", 4, "maximum in-flight AppSec checks")
	cmd.Flags().IntVar(&appSec.MaxBodyBytes, "appsec-max-body-bytes", 0, "maximum captured body bytes to send to AppSec (0 = headers only)")
	cmd.Flags().DurationVar(&appSec.Timeout, "appsec-timeout", 2*time.Second, "timeout for each AppSec check")
	cmd.Flags().DurationVar(&captureIdleTimeout, "capture-idle-timeout", 10*time.Minute, "stop a running on-demand session after this long with no dashboard/API/MCP activity (0 = only at expiry)")
	cmd.Flags().BoolVar(&isolation.Enabled, "isolation", false, "detect and aggregate namespace crossings")
	cmd.Flags().StringArrayVar(&isolation.AllowedNamespaces, "isolation-allowed-namespace", nil, "expected namespace (name, src:name, or dst:name); repeatable")
	cmd.Flags().StringArrayVar(&isolation.AllowedPairs, "isolation-allowed-pair", nil, "expected directional crossing (source->destination); repeatable")
	cmd.Flags().StringVar(&isolation.IngressNamespace, "isolation-ingress-namespace", "", "namespace containing the ingress controller (default: all namespaces)")
	cmd.Flags().StringVar(&isolation.IngressSelector, "isolation-ingress-selector", hub.DefaultIngressSelector, "Kubernetes label selector matching the ingress controller pods and Services")
	cmd.Flags().BoolVar(&isolation.HostsFromIngress, "isolation-hosts-from-ingress", true, "inventory host rules from Kubernetes Ingress")
	cmd.Flags().BoolVar(&isolation.HostsFromIngressRoute, "isolation-hosts-from-ingressroute", true, "inventory host rules from Traefik IngressRoute and IngressRouteTCP")
	cmd.Flags().BoolVar(&isolation.Demo, "isolation-demo", false, "use the local demo worker's synthetic ingress inventory (off-cluster only)")
	cmd.Flags().BoolVar(&changeTimeline, "change-timeline", false, "serve GET /api/changes: namespace-scoped Kubernetes rollout/pod lifecycle events (needs list on core v1 events)")
	return cmd
}
