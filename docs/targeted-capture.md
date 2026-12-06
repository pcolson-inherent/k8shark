# Targeted packet capture

The target is configured at deployment time and applies to every capture session.
The dashboard start controls show the configured target and the number of pods
with eligible addresses in the hub's current inventory. The count is unavailable
until the hub has a valid inventory.

Set at least one field under `capture.target` in the Helm values to enable targeting.

```yaml
capture:
  target:
    namespaces: [payments, checkout]
    podName: ""
    podSelector: "app.kubernetes.io/name in (payments,checkout)"
```

Namespace names are exact and combined with OR. A nonempty `podName` matches an exact Kubernetes pod name. `podSelector` accepts Kubernetes label selectors, including equality, set membership and existence requirements. A pod must match every configured constraint. Leave all three fields empty for the default capture behavior. For a manual installation, configure the hub with `--capture-namespaces=payments,checkout`, `--capture-pod=example-0`, or `--capture-pod-selector='app in (payments,checkout)'` as needed, and pass `--targeted-capture` to **every** worker. Upgrade the hub and workers together. A targeted hub refuses worker connections lacking the targeted worker marker.

The worker processes a packet only when at least one of its visible IPv4 or IPv6 endpoints is eligible under a current lease. The AF_PACKET reader checks before handing a packet off, without a userspace packet queue in targeted mode. The routing loop checks again before TCP reassembly, DNS and L4 tracking, and protocol dissection. The hub uses its existing read-only pod-list permission. Workers require no Kubernetes API permissions. The hub inventories running, non-terminating pods, records their UIDs, and excludes host-network pods, known node addresses, and addresses claimed by multiple pods. NAT and the capture interface determine which endpoint IPs the worker can see.

The hub refreshes the complete paginated pod list every five seconds, with a four-second refresh timeout. A complete empty result admits no packets. A failed or partial list invalidates the inventory, as does exceeding the 50,000-pod or 100,000-address bound. Each successful inventory expires 15 seconds after its refresh started. Workers check for updates every two seconds, immediately invalidate their local scope on a failed check, and independently enforce the expiry. Pod deletion and IP reuse take effect after discovery and delivery of a new inventory. During the polling window, the prior identity can still be attributed to an IP. A change in eligible IPs or their owning UIDs discards the previous assembly and protocol state, including pending flows and unsent entries, and aborts any in-flight worker write. The hub rejects frames from superseded or expired inventory generations. Packets buffered before a new scope arrives are skipped. Entries already accepted by the hub remain in its retention window.

Hub logs report inventory refresh failures and changes in eligible IP count. Worker logs report installed scope sizes and when capture is blocked. `captureLive` on the worker status still reports the AF_PACKET source, including while its scope admits zero packets.

An unexpired worker scope can renew the same inventory generation without
downloading the IP list again. A new generation always requires a full
snapshot; unavailable or expired inventory cannot be renewed.

Targeted mode requires AF_PACKET alone. Helm rejects worker demo, eBPF TLS and Hubble together with targeting. Worker CLI rejects demo, pcap replay and eBPF TLS. Hub CLI rejects Hubble and isolation demo. Hub pcap export remains available for retained entries. Worker scope is observability configuration and grants no namespace access control. Traffic involving a selected pod may still include peers outside the target namespaces, and the kernel ring can still see traffic that the worker discards.
