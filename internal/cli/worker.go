package cli

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/pablocolson/k8shark/internal/worker"
	"github.com/spf13/cobra"
)

func workerCmd() *cobra.Command {
	opts := worker.Options{}
	cmd := &cobra.Command{
		Use:   "worker",
		Short: "Run the node worker (captures traffic, streams to the hub)",
		Long: "Captures packets on this node, reconstructs L7 traffic and streams\n" +
			"entries to the hub. This is what the worker DaemonSet runs.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.Node == "" {
				opts.Node, _ = os.Hostname()
			}
			if opts.HubToken == "" {
				opts.HubToken = os.Getenv("K8SHARK_API_TOKEN")
			}
			if err := opts.ApplyCaptureProfile(cmd.Flags().Changed); err != nil {
				log.Error("invalid capture options", "err", err)
				return markReported(err)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := worker.Run(ctx, log, opts); err != nil {
				log.Error("worker failed", "err", err)
				return markReported(err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&opts.HubURL, "hub", "ws://localhost:8898/ws/worker", "hub worker WebSocket URL")
	cmd.Flags().StringVar(&opts.HubToken, "hub-token", "", "bearer token for the hub connection (default $K8SHARK_API_TOKEN)")
	cmd.Flags().StringVar(&opts.HubCA, "hub-ca", "", "PEM file with the CA verifying a wss:// hub certificate (default: system roots)")
	cmd.Flags().StringVar(&opts.Node, "node", "", "node name to report (default: hostname)")
	cmd.Flags().StringVar(&opts.NodeIP, "node-ip", "", "node host IP to report (default: omitted; the Helm chart injects status.hostIP)")
	cmd.Flags().StringVar(&opts.Iface, "iface", "", "capture interface (default: any)")
	cmd.Flags().BoolVar(&opts.Demo, "demo", false, "generate synthetic traffic instead of capturing")
	cmd.Flags().IntVar(&opts.DemoRPS, "demo-rps", 25, "synthetic entries per second in demo mode")
	cmd.Flags().StringVar(&opts.PcapFile, "pcap-file", "", "replay a pcap file through the dissectors instead of capturing live (offline analysis; works on any OS)")
	cmd.Flags().IntSliceVar(&opts.RedisPorts, "redis-ports", nil, "extra RESP ports labelled redis")
	cmd.Flags().IntSliceVar(&opts.ValkeyPorts, "valkey-ports", nil, "RESP ports labelled valkey")
	cmd.Flags().IntSliceVar(&opts.AMQPPorts, "amqp-ports", nil, "extra AMQP 0-9-1 ports (in addition to 5672)")
	cmd.Flags().IntSliceVar(&opts.MemcachedPorts, "memcached-ports", nil, "extra Memcached text ports (in addition to 11211)")
	// Keep accepting legacy invocations and deployment manifests.
	cmd.Flags().IntSlice("http-ports", nil, "legacy port allowlist extension")
	_ = cmd.Flags().MarkDeprecated("http-ports", "live capture accepts all ports by default")
	cmd.Flags().StringVar(&opts.CaptureProfile, "capture-profile", worker.ProfileFull, "full, or metadata: no bodies, raw samples or header dump, essential headers only, no stored values; explicit capture flags override it")
	cmd.Flags().StringVar(&opts.CaptureHeaders, "capture-headers", "", "HTTP headers to keep: all or essential (default: all, or essential with --capture-profile=metadata)")
	cmd.Flags().BoolVar(&opts.CaptureBodies, "capture-bodies", true, "capture and store request/response bodies")
	cmd.Flags().BoolVar(&opts.RedactHeaders, "redact-headers", true, "scrub credential-bearing HTTP header values (authorization, cookie, ...), sensitive query params (token, api_key, ...) and RESP auth command args (AUTH, HELLO, CONFIG SET requirepass); also masks those plus Postgres/MySQL/AMQP/Kafka/Mongo auth credentials in the raw view — use --raw-bytes=-1 to drop raw capture entirely")
	cmd.Flags().BoolVar(&opts.RedactPGParams, "redact-pg-params", false, "replace all Postgres Bind parameter values with [REDACTED], and mask them in the raw view (all-or-nothing: bind params carry no name to redact selectively)")
	cmd.Flags().IntVar(&opts.BodyBytes, "body-bytes", 0, "max body bytes per direction (0=default 4096)")
	cmd.Flags().IntVar(&opts.RawBytes, "raw-bytes", 0, "max raw bytes hex-dumped per direction (0=default 2048, <0 disables)")
	cmd.Flags().Int64Var(&opts.PendingBudgetBytes, "pending-budget-bytes", 0, "max bytes of request data held while awaiting replies; a connection that exceeds it is reported unpaired (0=default 32 MiB)")
	cmd.Flags().Int64Var(&opts.QueueBudgetBytes, "queue-budget-bytes", 0, "max bytes of entries queued for the hub; newer entries are dropped beyond it (0=default 32 MiB)")
	cmd.Flags().BoolVar(&opts.EnableTLS, "enable-tls", false, "attach eBPF uprobes to OpenSSL/boringssl to capture decrypted TLS traffic (linux only)")
	cmd.Flags().BoolVar(&opts.Targeted, "targeted-capture", false, "require a live pod IP scope from the hub")
	cmd.Flags().BoolVar(&opts.EnableGoTLS, "enable-go-tls", false, "attach eBPF uprobes to Go crypto/tls (not yet implemented)")
	cmd.Flags().StringVar(&opts.ProcRoot, "proc-root", "/proc", "proc filesystem root for eBPF TLS target discovery (e.g. /host/proc when bind-mounted)")
	return cmd
}
