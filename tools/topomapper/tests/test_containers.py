import contextlib
import io
import json
import os
import random
import re
import shutil
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from topomapper import cli  # noqa: E402
from topomapper.anonymize import anonymize  # noqa: E402
from topomapper.containers import compose, engine, kube, proxies  # noqa: E402
from topomapper.containers.estate import (Estate, Port, Route, Workload, assemble,  # noqa: E402
                                          port_texts)
from topomapper.model import Topology  # noqa: E402
from topomapper.render import render  # noqa: E402
from topomapper.render.labels import node_lines, short_image  # noqa: E402
from topomapper.render.layout import layout  # noqa: E402
from topomapper.render.views import apply_view, choose  # noqa: E402

try:
    import yaml  # noqa: F401
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "containers")
SHOP, K8S = os.path.join(FIXTURES, "shop"), os.path.join(FIXTURES, "k8s")
INSPECT, NETWORKS = os.path.join(FIXTURES, "inspect.json"), os.path.join(FIXTURES, "networks.json")


def run(*argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            mock.patch.object(sys, "stdin", io.StringIO(stdin)):
        status = cli.main(["containers", *argv])
    return status, out.getvalue(), err.getvalue()


def collect(*argv, stdin=""):
    status, out, err = run(*argv, stdin=stdin)
    assert status == 0, err
    topo = Topology.loads(out)
    assert not topo.validate(), topo.validate()
    return topo


def links(topo, kind):
    """{(source, target): attrs}, by the last part of each ID."""
    return {(l.source.split(":", 3)[-1], l.target.split(":", 3)[-1]): l.attrs
            for l in topo.links.values() if l.kind == kind}


def node(topo, tail):
    return next(n for n in topo.nodes.values() if n.id.endswith(":" + tail))


class ProxyConfigTest(unittest.TestCase):
    def pairs(self, routes):
        return {(h, r.target, r.port) for r in routes for h in r.hosts or [""]}

    def test_nginx_follows_includes_variables_and_upstreams(self):
        files = {
            "/etc/nginx/nginx.conf": "http { include /data/sites/*.conf; include conf.d/x[.]conf; }",
            "/data/sites/1.conf": 'server { set $server "app"; set $port 8080; server_name a.example.net;\n'
                                  "location / { include conf.d/include/proxy.conf; } }",
            "/etc/nginx/conf.d/include/proxy.conf": "proxy_pass http://$server:$port$request_uri;",
            "/etc/nginx/conf.d/x.conf": "upstream pool { server one:1; server two:2 weight=3; }\n"
                                        "server { server_name b.example.net; # server_name no.example.net;\n"
                                        "location /api { proxy_pass http://pool; } }",
            "/etc/nginx/unused/old.conf": "server { server_name old.example.net; location / { proxy_pass http://old; } }",
        }
        self.assertEqual(self.pairs(proxies.nginx(files)), {
            ("a.example.net", "app", 8080), ("b.example.net/api", "one", 1), ("b.example.net/api", "two", 2)})

    def test_nginx_with_only_part_of_the_configuration(self):
        files = {"/etc/nginx/conf.d/default.conf":
                 "server { listen 81; location ~ \\.php$ { fastcgi_pass php:9000; } "
                 "location / { proxy_pass http://unix:/run/x.sock; } }"}
        self.assertEqual(self.pairs(proxies.nginx(files)), {(":81", "php", 9000)})

    def test_nginx_survives_odd_input(self):
        for text in ("", "}", "{{{", "server {", 'a "unterminated', "x_by_lua_block { if a then { } end } server {}",
                     "include *;", "include a.conf;"):
            proxies.nginx({"/etc/nginx/nginx.conf": text, "/etc/nginx/a.conf": "include /etc/nginx/a.conf;"})

    def test_caddy(self):
        text = """
        { email me@example.net }
        (common) { encode gzip }
        a.example.net, https://b.example.net {
            import common
            handle /api/* { reverse_proxy api:9000 }
            reverse_proxy app:3000 app2:3000
        }
        *.example.net {
            @tv host tv.example.net
            handle @tv { reverse_proxy {
                to media:8096
            } }
        }
        """.replace("{ email me@example.net }", "{\nemail me@example.net\n}").replace(
            "{ encode gzip }", "{\nencode gzip\n}").replace(
            "{ reverse_proxy api:9000 }", "{\nreverse_proxy api:9000\n}").replace(
            "handle @tv { reverse_proxy {", "handle @tv {\nreverse_proxy {").replace("} }", "}\n}")
        self.assertEqual(self.pairs(proxies.caddy(text)), {
            ("a.example.net/api", "api", 9000), ("b.example.net/api", "api", 9000),
            ("a.example.net", "app", 3000), ("b.example.net", "app", 3000),
            ("a.example.net", "app2", 3000), ("b.example.net", "app2", 3000),
            ("tv.example.net", "media", 8096)})
        self.assertEqual(self.pairs(proxies.caddy("example.net\nreverse_proxy web:80")),
                         {("example.net", "web", 80)})

    def test_traefik_and_cloudflared(self):
        labels = {"traefik.http.routers.a.rule": "Host(`a.example.net`) || Host(`b.example.net`)",
                  "traefik.http.services.a.loadbalancer.server.port": "81"}
        (kind, route), = proxies.label_routes(labels)
        self.assertEqual((kind, route.hosts, route.port), ("traefik", ["a.example.net", "b.example.net"], 81))
        self.assertEqual(proxies.label_routes({**labels, "traefik.enable": "false"}), [])
        doc = {"http": {"routers": {"r": {"rule": "Host(`c.example.net`)", "service": "s"}},
                        "services": {"s": {"loadBalancer": {"servers": [{"url": "http://c:8080"}]}}}}}
        self.assertEqual(self.pairs(proxies.traefik_file(doc)), {("c.example.net", "c", 8080)})
        doc = {"ingress": [{"hostname": "d.example.net", "service": "http://d:80"},
                           {"service": "http_status:404"}]}
        self.assertEqual(self.pairs(proxies.cloudflared(doc)), {("d.example.net", "d", 80)})

    def test_proxy_kind(self):
        for image, kind in (("docker.io/jc21/nginx-proxy-manager:latest", "nginx"), ("caddy:2-alpine", "caddy"),
                            ("nginxinc/nginx-unprivileged:stable", "nginx"), ("traefik@sha256:0", "traefik"),
                            ("nginx/nginx-prometheus-exporter:1", ""), ("registry:5000/team/app", ""),
                            ("lscr.io/linuxserver/swag", "nginx"), ("postgres", "")):
            self.assertEqual(proxies.proxy_kind(image), kind, image)

    def test_env_hosts(self):
        self.assertEqual(proxies.env_hosts(["postgres://u:p@db:5432/x", "redis", "a:1,b:2", "two words"]),
                         ["a", "b", "db", "redis"])


class InspectTest(unittest.TestCase):
    """Saved `inspect` output; the live collector uses the same parser."""

    def setUp(self):
        self.topo = collect(INSPECT, NETWORKS, "--env-links", "--name", "box")

    def test_containers_of_a_service_are_replicas(self):
        web = node(self.topo, "shop/web")
        self.assertEqual((web.label, web.attrs["replicas"], web.attrs["health"]), ("web", 2, "unhealthy"))
        self.assertEqual(web.attrs["containers"], ["shop-web-1", "shop-web-2"])
        self.assertEqual(node(self.topo, "shop/db").label, "database")   # its own container_name

    def test_networks(self):
        self.assertEqual(node(self.topo, "shop_default").attrs["subnets"], ["10.31.0.0/24"])
        self.assertTrue(node(self.topo, "shop_default").attrs["internal"])
        self.assertNotIn("ctr:network:box:host", self.topo.nodes)
        members = links(self.topo, "network-member")
        self.assertIn(("edge_default", "sidecar"), members)              # through the gateway it shares

    def test_ports_and_audience(self):
        published = [l for l in self.topo.links.values() if l.kind == "publish"]
        self.assertEqual([(l.source, l.attrs["ports"]) for l in published], [("ext:external:clients", [":80"])])
        self.assertEqual(node(self.topo, "shop/db").attrs["ports"][0]["audience"], "host")

    def test_routes_and_dependencies(self):
        self.assertEqual(links(self.topo, "route"), {("edge/gateway", "shop/web"): {
            "hosts": ["shop.example.net/v2"], "ports": [3000]}})
        depends = links(self.topo, "depends-on")
        self.assertEqual(depends[("shop/web", "shop/db")]["evidence"], ["compose", "environment"])
        self.assertEqual(depends[("sidecar", "edge/gateway")]["evidence"], ["shares its network"])

    def test_nothing_secret_is_kept(self):
        self.assertNotIn("not-a-real", self.topo.dumps())
        self.assertNotIn("secret.label", self.topo.dumps())

    def test_labels_say_what_matters(self):
        self.assertIn("[exited]", node_lines(node(self.topo, "shop/db")))
        self.assertIn("host only :5432", node_lines(node(self.topo, "shop/db")))
        self.assertIn("engine socket", node_lines(node(self.topo, "edge/gateway")))
        self.assertIn("shares gateway's network", node_lines(node(self.topo, "sidecar")))


FAKE_ENGINE = r"""#!/bin/sh
echo "$@" >> "$FAKE/log"
case "$1" in
  --version) echo "podman version 9.9.9";;
  ps) echo "WARN: harmless" >&2; [ "$2" = "-aq" ] && printf 'aaa\nbbb\n'; exit 0;;
  inspect) for last; do :; done; cat "$FAKE/$last.json";;
  network) if [ "$2" = ls ]; then echo n1; else cat "$FAKE/net.json"; fi;;
  pod) ;;
  exec) shift 2; "$@" ;;
esac
"""


class LiveEngineTest(unittest.TestCase):
    """The real scripts, run by a real shell against a fake engine."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for name, text in (("podman", FAKE_ENGINE), ("tailscale", '#!/bin/sh\ncat "$FAKE/ts.json"\n')):
            path = os.path.join(self.dir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        with open(INSPECT, encoding="utf-8") as f:
            items = json.load(f)
        items[0]["Config"]["Image"] = "nginx:1"
        items[3]["State"]["Status"] = "running"
        self.write("aaa.json", items[0])
        self.write("bbb.json", items[3])
        self.write("net.json", [{"name": "edge_default", "subnets": [{"subnet": "10.30.0.0/24"}]}])
        self.write("ts.json", {"TCP": {"5433": {"TCPForward": "127.0.0.1:5432"}}})
        self.conf = os.path.join(self.dir, "etc")
        os.makedirs(self.conf)
        with open(os.path.join(self.conf, "nginx.conf"), "w", encoding="utf-8") as f:
            f.write("http { server { server_name it's.example.net; location / { proxy_pass http://gone:1; } } }")
        with open(os.path.join(self.conf, "private.key"), "w", encoding="utf-8") as f:
            f.write("not-a-real-key")
        env = {"PATH": self.dir + os.pathsep + os.environ["PATH"], "FAKE": self.dir}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name, data):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as f:
            f.write(json.dumps(data) + "\n")

    def collect(self, *argv):
        dirs = {**proxies.CONFIG_DIRS, "nginx": (self.conf,)}
        with mock.patch.object(proxies, "CONFIG_DIRS", dirs):
            return collect("--name", "box", *argv)

    def log(self):
        with open(os.path.join(self.dir, "log"), encoding="utf-8") as f:
            return f.read()

    def test_collects_end_to_end(self):
        for argv in ((), ("--engine", "podman")):       # a warning on stderr isn't a failure
            topo = self.collect(*argv)
            self.assertEqual(node(topo, "box").attrs["engine_version"], "9.9.9")
            self.assertEqual(node(topo, "edge_default").attrs["subnets"], ["10.30.0.0/24"])
            port = node(topo, "shop/db").attrs["ports"][0]
            self.assertEqual((port["audience"], port["front_port"]), ("tailnet", 5433))
            missing = node(topo, "missing/gone:1")
            self.assertEqual(missing.attrs["problem"], "no such container")
            self.assertTrue(any("gone:1: no such container" in w for w in topo.meta["warnings"]))

    def test_only_asks_for_what_it_needs(self):
        shells = []
        real = engine.Shell.__call__

        def spy(shell, script):
            shells.append(real(shell, script))
            return shells[-1]
        with mock.patch.object(engine.Shell, "__call__", spy):
            self.collect()
        self.assertNotIn("not-a-real-key", "".join(shells))
        self.assertNotIn(".Config.Env", self.log())
        self.collect("--env-links")
        self.assertIn(".Config.Env", self.log())

    def test_only_read_commands_run(self):
        self.collect("--env-links")
        # The template spans one line, so the first word of each is the command.
        self.assertLessEqual({l.split()[0] for l in self.log().splitlines() if l.strip()},
                             {"--version", "ps", "inspect", "network", "pod", "exec"})

    def test_no_proxy_config(self):
        topo = self.collect("--no-proxy-config")
        self.assertEqual(links(topo, "route"), {})
        self.assertNotIn("exec", self.log())

    def test_errors_are_explained(self):
        with mock.patch.object(engine.Shell, "__call__", lambda self, script: ""):
            status, _, err = run()
        self.assertEqual(status, 2)
        self.assertIn("no working Podman or Docker", err)

    def test_an_unreachable_host_does_not_lose_the_others(self):
        def only_local(shell, script, real=engine.Shell.__call__):
            if shell.destination:
                raise RuntimeError("cannot connect to me@far over SSH: refused")
            return real(shell, script)
        with mock.patch.object(engine.Shell, "__call__", only_local):
            status, out, err = run("local", "me@far")
            self.assertEqual(status, 0)
            self.assertIn("cannot connect to me@far", err)
            self.assertEqual(run("me@far")[0], 2)


class ShellTest(unittest.TestCase):
    def test_ssh_arguments(self):
        self.assertEqual(engine.Shell("me@box:2222").argv[-5:], ["-p", "2222", "--", "me@box", "sh -s"])
        self.assertEqual(engine.Shell().argv, ["sh", "-s"])
        for bad in ("-oProxyCommand=x", "a b", "a;b", "$(x)"):
            with self.assertRaises(ValueError):
                engine.Shell(bad)

    def test_host_facts(self):
        self.assertEqual(engine.listening_ports("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 1 [::]:80 [::]:*\n"
                                                "tcp46 0 0 *.8888 *.* LISTEN"), {22, 80, 8888})
        self.assertEqual(engine.host_addresses("inet 127.0.0.1/8\n inet 192.0.2.4/24 x\n inet6 fe80::1/64\n"
                                               "inet6 2001:db8::4 prefixlen 64"), {"192.0.2.4", "2001:db8::4"})
        serve = json.dumps({"Web": {"box.example.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3000"}}}},
                            "AllowFunnel": {"box.example.net:443": True}})
        self.assertEqual(engine.tailscale_fronts(serve), {3000: [("internet", 443)]})
        self.assertEqual(engine.tailscale_fronts("not json"), {})


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
class ComposeTest(unittest.TestCase):
    def shop(self, *argv):
        with mock.patch.dict(os.environ, {"TAG": "1.4"}):
            return collect(SHOP, *argv)

    def test_design(self):
        topo = self.shop("--env-links")
        web = node(topo, "shop/web")
        self.assertEqual((web.attrs["image"], web.attrs["replicas"]), ("registry.example.net/shop/web:1.4", 3))
        self.assertEqual(web.attrs["networks"], ["edge", "shop_back"])
        self.assertEqual(web.attrs["ports"][0]["host_port"], 8080)       # from compose.override.yaml
        self.assertEqual(node(topo, "shop/debug").attrs["ports"][0]["host_port"], 2222)   # not base 60
        self.assertEqual(node(topo, "shop/debug").attrs["networks"], ["edge", "shop_back"])
        self.assertEqual(node(topo, "shop/metrics").attrs["network_mode"], "host")
        self.assertEqual(node(topo, "shop_back").attrs["subnets"], ["10.20.0.0/24"])
        self.assertNotIn("not-a-real", topo.dumps())

    def test_mounted_proxy_configuration(self):
        routes = links(self.shop(), "route")
        self.assertEqual(routes[("shop/proxy", "shop/web")]["hosts"], ["shop.example.net", "www.shop.example.net"])
        self.assertIn(("shop/proxy", "missing/legacy:9000"), routes)

    def test_environment_only_when_asked(self):
        self.assertNotIn(("shop/web", "shop/redis"), links(self.shop(), "depends-on"))
        self.assertIn(("shop/web", "shop/redis"), links(self.shop("--env-links"), "depends-on"))

    def test_projects_joined_by_an_external_network(self):
        topo = collect(FIXTURES, "--name", "x")
        members = {t for s, t in links(topo, "network-member") if s == "edge"}
        self.assertEqual(members, {"edge/blog", "shop/proxy", "shop/web", "shop/debug"})
        self.assertIn("ctr:workload:x:edge/db", topo.nodes)              # two services called db
        self.assertIn("ctr:workload:x:shop/db", topo.nodes)

    def test_interpolation(self):
        env = {"A": "a", "EMPTY": ""}
        for text, want in (("$A-${A}", "a-a"), ("${B:-x}", "x"), ("${EMPTY:-x}${EMPTY-y}", "x"), ("$$A", "$A"),
                           ("${B:-${A}z}", "az"), ("${B}", "${B}"), ("${A:+on}${B:+on}", "on"), ("5$", "5$")):
            self.assertEqual(compose.interpolate(text, env), want, text)

    def test_ports(self):
        def parsed(item):
            return [(p.host_ip, p.host_port, p.port, p.protocol, p.audience) for p in compose.parse_port(item)]
        self.assertEqual(parsed("8080:80"), [("", 8080, 80, "tcp", "network")])
        self.assertEqual(parsed("127.0.0.1:53:53/udp"), [("127.0.0.1", 53, 53, "udp", "host")])
        self.assertEqual(parsed("[::1]:80:80"), [("::1", 80, 80, "tcp", "host")])
        self.assertEqual([p[1:3] for p in parsed("3000-3001:4000-4001")], [(3000, 4000), (3001, 4001)])
        self.assertEqual(parsed("80"), [])                              # a random host port
        self.assertEqual(parsed({"target": "80", "published": "8080"}), [("", 8080, 80, "tcp", "network")])
        self.assertEqual(parsed("nonsense"), [])

    def test_include_extends_and_env_file(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in (
                    ("compose.yaml", "include: [other/compose.yaml]\nservices:\n  a: {extends: {file: base.yaml, "
                                     "service: base}, ports: ['${P}:1']}\n"),
                    (".env", "P=9001 # comment\n"),
                    ("base.yaml", "services: {base: {image: 'x:1', depends_on: [nope]}}\n"),
                    ("other/compose.yaml", "services: {b: {image: 'y:2', labels: !reset []}}\n")):
                os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(text)
            topo = collect(d, "--name", "x")
        images = {n.label: n.attrs.get("image") for n in topo.by_kind("workload")}
        self.assertEqual(images, {"a": "x:1", "b": "y:2"})
        self.assertEqual(node(topo, "clients").kind, "external")

    def test_bad_input_is_an_error_not_a_traceback(self):
        for stdin in ("a: [", "just text", "a: 1", json.dumps({"schema": "topomap/1"})):
            status, _, err = run("-", stdin=stdin)
            self.assertEqual(status, 2, stdin)
            self.assertIn("topomapper: error:", err)
        self.assertIn("ssh://nowhere", run("nowhere")[2])


class JsonDesignTest(unittest.TestCase):
    def test_compose_config_json_needs_no_yaml(self):
        doc = {"name": "p", "services": {"a": {"image": "x", "ports": [{"target": 80, "published": "81"}]}}}
        with mock.patch.dict(sys.modules, {"yaml": None}):
            topo = collect("-", stdin=json.dumps(doc))
            status, _, err = run("-", stdin="services: {a: {image: x}}")
        self.assertEqual(node(topo, "p/a").attrs["ports"][0]["host_port"], 81)
        self.assertEqual(status, 2)
        self.assertIn("topomapper[containers]", err)


class KubernetesTest(unittest.TestCase):
    @unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
    def test_manifests(self):
        topo = collect(K8S, "--env-links")
        api = node(topo, "prod/deployment/api")
        self.assertEqual((api.attrs["replicas"], api.attrs["sidecar_images"]), (2, ["fluent/fluent-bit:3"]))
        self.assertIn("ctr:workload:k8s:prod/rollout/web", topo.nodes)   # found by shape, not kind
        self.assertEqual(node(topo, "prod/statefulset/db").attrs["mounts"], [{"type": "claim", "volume": "data"}])
        routes = links(topo, "route")
        self.assertEqual(routes[("prod/public", "prod/deployment/api")],
                         {"hosts": ["api.example.net"], "ports": [80], "via": "api"})
        self.assertIn(("prod/public", "missing/retired:80"), routes)
        self.assertIn(("prod/deployment/api", "prod/statefulset/db"), links(topo, "depends-on"))
        published = {l.target.rsplit("/", 1)[-1]: l.attrs["ports"] for l in topo.links.values()
                     if l.kind == "publish"}
        self.assertEqual(published, {"public": [":443"], "web": [":443"]})

    def test_owned_pods_and_namespaces(self):
        def pod(name, ns, owner=False):
            meta = {"name": name, "namespace": ns, **({"ownerReferences": [{}]} if owner else {})}
            return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": {"containers": [{"image": "x"}]}}
        objects = kube.flatten([{"kind": "List", "items": [pod("a", "one"), pod("b", "one", True), pod("c", "two")]}])
        self.assertEqual(sorted(kube.build(objects, "k").workloads), [("one", "pod/a"), ("two", "pod/c")])
        self.assertEqual(sorted(kube.build(objects, "k", namespaces=["two"]).workloads), [("two", "pod/c")])

    def test_cluster_never_asks_for_secrets(self):
        calls = []

        def fake(args, text=None):
            calls.append(list(args))
            return "ctx" if "current-context" in args else '{"kind": "List", "items": []}'
        with mock.patch.object(kube, "_kubectl", fake):
            collect("k8s:prod", "-n", "one")
        self.assertTrue(calls and all(c[:4] == ["kubectl", "--context", "prod", "get"] for c in calls), calls)
        self.assertFalse([c for c in calls if "secret" in " ".join(c) or "configmap" in " ".join(c)])

    def test_httproute(self):
        workload = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "a"},
                    "spec": {"template": {"metadata": {"labels": {"x": "y"}}, "spec": {"containers": [{"image": "i"}]}}}}
        service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s"}, "spec": {"selector": {"x": "y"}}}
        route = {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": {"name": "r"},
                 "spec": {"parentRefs": [{"name": "gw"}], "hostnames": ["r.example.net"],
                          "rules": [{"backendRefs": [{"name": "s", "port": 80}]}]}}
        topo = assemble([kube.build([workload, service, route], "k")])
        self.assertEqual(links(topo, "route")[("default/r", "default/deployment/a")]["hosts"], ["r.example.net"])


def two_hosts():
    edge = Estate("edge", "engine", addresses={"192.0.2.2"}, listening={80})
    edge.add(Workload("edge", "proxy", image="caddy:2", proxy="caddy", status="running", ports=[Port(80, 80)],
                      networks={"web": ["10.1.0.2"]}, routes=[
                          Route(["tv.example.net"], "192.0.2.5", 8096), Route(["self.example.net"], "127.0.0.1", 80),
                          Route(["dead.example.net"], "192.0.2.2", 9999), Route(["far.example.net"], "198.51.100.7", 1),
                          Route(["ip.example.net"], "10.1.0.3", 1), Route(["cut.example.net"], "alone", 1)]))
    edge.add(Workload("blog", "app", networks={"web": ["10.1.0.3"]}))
    edge.add(Workload("other", "alone", networks={"elsewhere": []}))
    nas = Estate("nas", "engine", addresses={"192.0.2.5"})
    nas.add(Workload("media", "tv", ports=[Port(8096, 8096)], networks={"media": []}))
    return [edge, nas]


class ResolveTest(unittest.TestCase):
    def test_where_routes_lead(self):
        topo = assemble(two_hosts())
        routes = {tuple(l.attrs["hosts"]): (l.target, l.attrs.get("problem")) for l in topo.links.values()
                  if l.kind == "route"}
        self.assertEqual(routes, {
            ("tv.example.net",): ("ctr:workload:nas:media/tv", None),    # across hosts
            ("dead.example.net",): ("ctr:workload:edge:missing/192.0.2.2:9999", None),
            ("far.example.net",): ("ext:external:198.51.100.7:1", None),
            ("ip.example.net",): ("ctr:workload:edge:blog/app", None),
            ("cut.example.net",): ("ctr:workload:edge:other/alone", "no shared network")})

    def test_unknown_listeners_are_never_called_dead(self):
        estates = two_hosts()
        estates[0].listening = None
        self.assertIn("ext:external:192.0.2.2:9999", assemble(estates).nodes)

    def test_same_name_twice_is_refused(self):
        with self.assertRaisesRegex(ValueError, "--name"):
            assemble([Estate("a", "engine"), Estate("A", "engine")])

    def test_port_texts(self):
        self.assertEqual(port_texts([(81, "tcp"), (80, "tcp"), (53, "udp"), (80, "tcp")]), [":53/udp", ":80-81"])

    def test_short_image(self):
        for image, want in (("docker.io/library/postgres:16@sha256:0", "postgres:16"), ("a/b:latest", "b"),
                            ("vaultwarden/server:latest", "vaultwarden/server"), ("reg.example.net:5000/x", "x")):
            self.assertEqual(short_image(image), want)


def random_design(seed):
    """An arbitrary, valid architecture: several hosts, shared networks,
    proxies with many routes, tangled dependencies (cycles included)."""
    r = random.Random(seed)
    estates = []
    for h in range(r.choice([1, 1, 2, 3])):
        e = Estate(f"h{h}", "engine", addresses={f"192.0.2.{h}"})
        for g in range(r.randint(1, 8)):
            for i in range(r.randint(1, 6)):
                nets = {f"g{g}_default": []}
                nets.update({n: [] for n, p in (("shared", .3), (f"g{g}_back", .2)) if r.random() < p})
                e.add(Workload(f"g{g}", f"s{i}", image=r.choice(["postgres:1", "app:2", "nginx:1"]), networks=nets,
                               ports=[Port(80, 8000 + g * 20 + i, audience=r.choice(["network", "tailnet", "host"]))]
                               if r.random() < .4 else [],
                               depends=[(f"s{j}", "compose") for j in range(6) if j != i and r.random() < .2]))
        everything = list(e.workloads.values())
        for proxy in r.sample(everything, min(len(everything), r.randint(0, 3))):
            proxy.proxy = "nginx"
            proxy.routes = [Route([f"n{k}.example.net"], r.choice([r.choice(everything).name, "gone",
                                                                 f"192.0.2.{r.randint(0, 3)}"]),
                                  r.choice([80, 8000, 8020])) for k in range(r.randint(1, 30))]
        estates.append(e)
    return assemble(estates)


def crosses(p, q, box, slack=2):
    """Whether the stretch p-q passes through the inside of a box."""
    t0, t1 = 0.0, 1.0
    for a, d, low, size in ((p[0], q[0] - p[0], box.x, box.w), (p[1], q[1] - p[1], box.y, box.h)):
        low, high = low + slack, low + size - slack
        if d == 0:
            if not low < a < high:
                return False
        else:
            near, far = sorted(((low - a) / d, (high - a) / d))
            t0, t1 = max(t0, near), min(t1, far)
    return t0 < t1


class ViewTest(unittest.TestCase):
    def assert_clear(self, topo, view, direction):
        """No line runs through a box that isn't one of its ends."""
        drawn = apply_view(topo, view)
        self.assertEqual(drawn.validate(), [])
        lay = layout(drawn, direction)
        leaves = [b for b in lay.boxes.values() if not b.container]
        for route in lay.routes:
            for end, near, far in ((route.link.source, *route.points[:2]), (route.link.target, *route.points[:-3:-1])):
                box = lay.boxes[end]
                x, y, w, h = box.icon
                if not box.container and box.y + box.h > y + h + 1:      # text under an icon
                    text = SimpleNamespace(x=box.x, y=y + h, w=box.w, h=box.y + box.h - y - h)
                    self.assertFalse(crosses(near, far, text), f"{view} {direction}: {route.link.id} over text")
            for box in leaves:
                if box.id not in (route.link.source, route.link.target):
                    for p, q in zip(route.points, route.points[1:]):
                        self.assertFalse(crosses(p, q, box), f"{view} {direction}: {route.link.id} over {box.id}")
        return lay

    def test_no_line_crosses_a_box_in_any_design(self):
        for seed in range(12):
            topo = random_design(seed)
            for view in ("networks", "traffic", "dependencies"):
                for direction in ("TB", "LR"):
                    with self.subTest(seed=seed, view=view, direction=direction):
                        self.assert_clear(topo, view, direction)

    def test_layers_that_wrap_still_leave_lanes(self):
        e = Estate("h", "engine")
        e.add(Workload("", "p", proxy="nginx", ports=[Port(80, 80)], routes=[
            Route([f"a{i}.example.net"], f"w{i}", 80) for i in range(70)]))
        for i in range(70):
            e.add(Workload("", f"w{i}"))
        for direction in ("TB", "LR"):
            lay = self.assert_clear(assemble([e]), "traffic", direction)
            self.assertTrue(any(len(r.bends) > 2 for r in lay.routes))

    def test_networks_view_never_overstates_membership(self):
        """A project's box stands for its network, so a workload that isn't
        on it has to say so."""
        e = Estate("h", "engine")
        for i in range(5):
            e.add(Workload("m", f"s{i}", networks={"m_default": []} if i else {"m_side": []}))
        e.add(Workload("n", "x", networks={"m_side": []}))
        out = apply_view(assemble([e]), "networks")
        self.assertEqual(out.nodes["ctr:workload:h:m/s0"].attrs["off_network"], "m_default")
        self.assertEqual(out.nodes["ctr:workload:h:m/s0"].attrs["on_networks"], ["m_side"])
        self.assertNotIn("off_network", out.nodes["ctr:workload:h:m/s1"].attrs)

    def test_traffic_view_reads_left_to_right(self):
        lay = layout(apply_view(assemble(two_hosts()), "traffic"), "LR")
        x = {n: b.x for n, b in lay.boxes.items()}
        self.assertLess(x["ext:external:clients"], x["ctr:workload:edge:edge/proxy"])
        self.assertLess(x["ctr:workload:edge:edge/proxy"], x["ctr:workload:nas:media/tv"])
        self.assertIn("in media on nas", lay.boxes["ctr:workload:nas:media/tv"].lines)

    def test_a_host_with_nothing_on_it_is_a_warning_not_an_empty_box(self):
        topo = assemble([*two_hosts(), Estate("bare", "engine")])
        self.assertIn("ctr:host:bare", topo.nodes)
        self.assertNotIn("ctr:host:bare", apply_view(topo, "networks").nodes)

    def test_drawio_boxes_do_not_hide_the_links_inside(self):
        """draw.io stacks cells in file order, and links are written first."""
        text = render(collect(INSPECT, NETWORKS), "drawio", view="all")
        cells = re.findall(r'topomapper_kind="container-(?:host|group)".*?style="([^"]*)"', text, re.S)
        self.assertGreater(len(cells), 2)
        for style in cells:
            self.assertIn("fillColor=none", style)

    def test_view_is_chosen_and_everything_renders(self):
        topo = assemble(two_hosts())
        self.assertEqual(choose(topo), "networks")
        for view in ("auto", "networks", "traffic", "dependencies", "all"):
            for fmt in ("svg", "drawio", "mermaid", "dot"):
                text = render(topo, fmt, view=view)
                self.assertEqual(text, render(topo, fmt, view=view))
        self.assertIn("how traffic gets in", render(topo, "svg", view="traffic"))
        merged = Topology.loads(topo.dumps())
        merged.add_node("net:device:sw1", "device", "sw1")
        self.assertEqual(choose(merged), "all")                         # other things stay in the picture
        plain = Topology()
        plain.add_node("net:device:sw1", "device", "sw1")
        with self.assertRaisesRegex(ValueError, "there are none"):
            render(plain, "svg", view="traffic")

    def test_json_holds_everything_whatever_the_view(self):
        with tempfile.TemporaryDirectory() as d:
            path, picture = os.path.join(d, "a.json"), os.path.join(d, "a.svg")
            status, _, err = run(INSPECT, "--view", "traffic", "-o", path, "-o", picture)
            self.assertEqual(status, 0, err)
            self.assertTrue(links(Topology.load(path), "network-member"))
            with open(picture, encoding="utf-8") as f:
                self.assertIn("how traffic gets in", f.read())


class AnonymizeContainersTest(unittest.TestCase):
    def test_names_hosts_images_and_paths_go(self):
        topo = collect(INSPECT, NETWORKS, "--env-links", "--name", "bigbox")
        out = anonymize(topo, ips="keep")
        self.assertEqual(out.validate(), [])
        text = out.dumps()
        for word in ("bigbox", "shop", "gateway", "database", "sidecar", "example.net", "traefik:v3", "docker.sock"):
            self.assertNotIn(word, text)
        self.assertEqual(len(out.nodes), len(topo.nodes))
        self.assertEqual(len(out.links), len(topo.links))
        self.assertFalse(out.meta.get("warnings"))
        strict = anonymize(topo, ips="keep", strict=True)
        self.assertEqual(strict.validate(), [])


if __name__ == "__main__":
    unittest.main()
