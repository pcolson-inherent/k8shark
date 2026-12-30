# On-demand capture with Argo CD

The [Helm chart](../helm/k8shark/values.yaml) enables on-demand capture by
default. The hub stores session state and expiry on the worker DaemonSet.
Its namespaced Role allows `get` and `patch` on that DaemonSet alone.
If the hub is down when a session expires, it stops the workers when it returns.

## Application settings

Merge the following into the Application's `spec`. Adjust the namespace for
your installation. If an ApplicationSet generates the Application, change
the template there.

```yaml
ignoreDifferences:
  - group: apps
    kind: DaemonSet
    name: k8shark-worker
    namespace: k8shark
    jqPathExpressions:
      - .metadata.annotations["k8shark.io/capture-state"]
      - .metadata.annotations["k8shark.io/capture-expiry"]
      - .spec.template.spec.nodeSelector["k8shark.io/capture-disabled"]
syncPolicy:
  syncOptions:
    - RespectIgnoreDifferences=true
```

These three fields let the hub start and stop workers across syncs. Argo CD
continues to manage images, resources and all other scheduling settings.

Stopping a session adds the selector `k8shark.io/capture-disabled: "true"`.
The DaemonSet then targets zero nodes and Kubernetes removes the pods.
Starting a session removes only that selector. **Never label a node with this
key or set it in `worker.nodeSelector`.**

## Migrating from scheduling gates

1. Apply the exclusions above before upgrading the chart and hub. Keep the
   previous scheduling gate exclusion during the migration.
2. Update the chart, hub and any plain manifests together. The hub removes the
   legacy `k8shark.io/capture-stopped` gate and preserves active session expiry.
3. Remove the old gate exclusion once every installation uses the selector.

For a rollback, stop capture first. Restore the previous manifests, hub image
and gate ownership rules together.
