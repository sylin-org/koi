# `koi-k8s`

The bridge polls annotated Services and EndpointSlices. It submits one complete leased snapshot to `PUT /v1/offers/observation`. Upgrade the daemon first. An older daemon rejects this request and the bridge retries without splitting the snapshot.

Readiness requires a matching namespace, Service label, named port and protocol, a concrete backend port and a ready address. Service owner references must match the current UID. Manually managed slices without a Service reference use the label and port rules. An unmatched port is discoverable without readiness evidence.

A writer ID fences replacement and withdrawal until lease expiry. Restarting a bridge after an unclean stop can require waiting one lease period. The lease lasts three poll intervals or 30 seconds, whichever is longer.

## Transport and credentials

Choose a trusted source. The CLI uses an explicit `--k8s-url` first, followed by one `--kubeconfig` file, pod service-account discovery when `KUBERNETES_SERVICE_HOST` is set, and finally the loopback proxy. Explicit URLs never inherit the pod or kubeconfig credentials. Specify the URL alongside an explicit token or CA.

- Use `--k8s-url https://control.example:6443 --k8s-ca ca.crt` with `KOI_K8S_TOKEN` for a configured API.
- In a pod, mount `/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt}`. The bridge uses the service IP and HTTPS port (default 443), verifies the server and reloads the token before each list request. Restart to pick up new CA roots.
- A trusted YAML or JSON kubeconfig supplies its current context, optional namespace, cluster server, `certificate-authority` or base64 `certificate-authority-data`, and bearer `token` or `tokenFile`. Paths are relative to that file. Use one file with bearer-only user entries. Client certificates, executable plugins, proxy-url, custom TLS names and insecure verification overrides are unsupported. Use a local `kubectl proxy` for other credential mechanisms.
- The Koi destination must permit the reserved `k8s:` owner. Use an Operator listener on loopback. A remote Pond listener and the container Workload listener do not allow these writes. When hardened, supply `KOI_TOKEN` and restart the bridge with a fresh token after a daemon restart. HTTPS requires the matching trust bundle. Keep tokens out of shell history.

## Install or build

```bash
cargo install koi-k8s --locked
# or from a workspace checkout:
cargo build --release -p koi-k8s

# Terminal 1: expose your cluster API over local HTTP
kubectl proxy --port=8001

# Terminal 2: start the bridge against your local Koi daemon
./target/release/koi-k8s \
  --k8s-url http://127.0.0.1:8001 \
  --koi-url http://127.0.0.1:5641 \
  --cluster homelab
```

## CLI flags and environment variables

| Flag | Environment variable | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `--k8s-url <URL>` | `KOI_K8S_URL` | `http://127.0.0.1:8001` | Explicit HTTP proxy or HTTPS API base URL |
| `--k8s-ca` | `KOI_K8S_CA` | None | Kubernetes PEM trust bundle for explicit API |
| `--kubeconfig` | `KUBECONFIG` | None | Trusted current-context file |
| `--koi-token` | `KOI_TOKEN` | None | Koi bearer only |
| `--koi-ca` | `KOI_CA` | None | Koi HTTPS trust bundle |
| `--koi-url <URL>` | `KOI_URL` | `http://127.0.0.1:5641` | Target Koi daemon base URL |
| `--token <TOKEN>` | `KOI_K8S_TOKEN` | None | Optional Bearer token sent to the Kubernetes API |
| `--namespace <NS>` | `KOI_K8S_NAMESPACE` | All namespaces | Restrict polling to one namespace |
| `--cluster <NAME>` | `KOI_K8S_CLUSTER` | `homelab` | Cluster label used for Koi offer owner (`k8s:<cluster>`) and `host` |
| `--interval-secs <N>` | `KOI_K8S_INTERVAL_SECS` | `5` (min `1`) | Polling interval in seconds |

## Service annotations

| Annotation | Example | Meaning |
| :--- | :--- | :--- |
| `koi.sylin.org/announce` | `"true"` or `"api"` | Required opt-in (`true`/`1`/`yes` uses `metadata.name`; custom string sets `service_name`) |
| `koi.sylin.org/type` | `"_http._tcp"` | DNS-SD service type (default `_http._tcp`; `._udp` selects all UDP ports, otherwise all TCP ports) |
| `koi.sylin.org/exposure` | `"lan_discoverable"` | `local_only`, `lan_discoverable` (default), or `mesh_https` |
| `koi.sylin.org/scope` | `"lan"` | Network scope tag (default `lan`) |
| `koi.sylin.org/scheme` | `"http"` | Optional URL scheme |
| `koi.sylin.org/node-ip` | `"192.168.1.50"` | Explicit node IP used with `NodePort` when no `LoadBalancer` ingress is present |

Address resolution order for each Service: `status.loadBalancer.ingress` (IP or hostname), then `koi.sylin.org/node-ip` with `nodePort`, then `spec.clusterIP` (unless `"None"`).

## Readiness and shutdown

Every matching port shares one logical service and service-level EndpointSlice readiness. The bridge indexes slices by namespace and service name. A report lasts three polling periods with a minimum of 30 seconds. Failures back off with jitter up to five minutes. A failed Kubernetes list marks retained coverage unavailable. Ctrl+C and Unix SIGTERM cancel pending work and give Koi up to three seconds to acknowledge an empty replacement for this owner. Check the logs for unconfirmed withdrawal. If Koi is unreachable, readiness will expire but offers can remain until the next replacement or daemon restart.

## Minimal RBAC (`ClusterRole`)

`koi-k8s` only calls `list` on `services` and `endpointslices` (use a `Role` instead of `ClusterRole` when scoping with `--namespace`):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: koi-k8s-reader
rules:
  - apiGroups: [""]
    resources: ["services"]
    verbs: ["list"]
  - apiGroups: ["discovery.k8s.io"]
    resources: ["endpointslices"]
    verbs: ["list"]
```
