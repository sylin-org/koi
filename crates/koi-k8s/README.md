# `koi-k8s`

Optional stateless Kubernetes bridge that polls annotated `Service` and `EndpointSlice` resources and projects them into Koi's Offer and batched readiness APIs (`PUT /v1/offers`, `POST /v1/evidence/readiness/batch`), keeping Kubernetes dependencies out of the core `koi` daemon.

## Important `0.1.0-dev.0` transport note

`koi-k8s` currently talks to the Kubernetes API over plain HTTP (`hyper` `HttpConnector`) and does not yet load `KUBECONFIG` or in-cluster TLS/service-account files directly. Run it alongside `kubectl proxy` (default `http://127.0.0.1:8001`) or a local TLS-terminating API proxy sidecar.

## Build and run

```bash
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
| `--k8s-url <URL>` | `KOI_K8S_URL` | `http://127.0.0.1:8001` | Plain-HTTP Kubernetes API base URL (such as `kubectl proxy`) |
| `--koi-url <URL>` | `KOI_URL` | `http://127.0.0.1:5641` | Target Koi daemon base URL |
| `--token <TOKEN>` | `KOI_K8S_TOKEN` | None | Optional Bearer token sent to the Kubernetes API |
| `--namespace <NS>` | `KOI_K8S_NAMESPACE` | All namespaces | Restrict polling to one namespace |
| `--cluster <NAME>` | `KOI_K8S_CLUSTER` | `homelab` | Cluster label used for Koi offer owner (`k8s:<cluster>`) and `host` |
| `--interval-secs <N>` | `KOI_K8S_INTERVAL_SECS` | `5` (min `1`) | Polling interval in seconds |

## Service annotations

| Annotation | Example | Meaning |
| :--- | :--- | :--- |
| `koi.sylin.org/announce` | `"true"` or `"api"` | Required opt-in (`true`/`1`/`yes` uses `metadata.name`; custom string sets `service_name`) |
| `koi.sylin.org/type` | `"_http._tcp"` | DNS-SD service type (default `_http._tcp`; `._udp` selects the first UDP port) |
| `koi.sylin.org/exposure` | `"lan_discoverable"` | `local_only`, `lan_discoverable` (default), or `mesh_https` |
| `koi.sylin.org/scope` | `"lan"` | Network scope tag (default `lan`) |
| `koi.sylin.org/scheme` | `"http"` | Optional URL scheme |
| `koi.sylin.org/node-ip` | `"192.168.1.50"` | Explicit node IP used with `NodePort` when no `LoadBalancer` ingress is present |

Address resolution order for each Service: `status.loadBalancer.ingress` (IP or hostname), then `koi.sylin.org/node-ip` with `nodePort`, then `spec.clusterIP` (unless `"None"`).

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
