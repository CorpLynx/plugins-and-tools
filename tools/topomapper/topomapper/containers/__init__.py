"""Container architectures: engines, compose files and Kubernetes.

Each source has a parser that fills in the same `estate.Estate`:

* `engine.py`   a live Podman or Docker host (here or over SSH), or saved `inspect` output
* `compose.py`  compose files, the design before anything runs
* `kube.py`     Kubernetes objects, from a cluster or from manifests
* `proxies.py`  which hostname a reverse proxy sends where (nginx, Caddy, Traefik, cloudflared)

`estate.assemble` then works out how they connect and builds the topology.
"""
