import json

import pytest

from muzzstack.agent import apptypes, paths


def spec(t, db=False, **opts):
    return {
        "id": "abc123def456", "owner": "alice", "name": "shop", "type": t,
        "domains": ["shop.example.com"], "uid": 10001, "gid": 10001, "port": 20005,
        "options": {"env": {"FOO": "bar"}, **opts},
        "limits": {"memory_mb": 512, "cpus": 1.0},
        "db": ({"name": "shop", "user": "shop", "password": "p", "root_password": "r"} if db else None),
    }


@pytest.mark.parametrize("t,db", [("static", False), ("php", True), ("magento", True),
                                  ("node", False), ("python", True)])
def test_compose_hardening(t, db):
    doc = apptypes.compose(spec(t, db))
    json.dumps(doc)  # must be serialisable
    site_dir = str(paths.site_dir("alice", "shop"))
    for name, svc in doc["services"].items():
        assert svc["security_opt"] == ["no-new-privileges:true"], name
        assert svc["cap_drop"] == ["ALL"], name
        assert "privileged" not in svc
        assert "network_mode" not in svc
        for p in svc.get("ports", []):
            assert p.startswith("127.0.0.1:"), p
        for vol in svc.get("volumes", []):
            body = vol[:-3] if vol.endswith(":ro") else vol
            src = body.rsplit(":", 1)[0]
            # Only named volumes, the site dir itself, or root-owned generated config.
            assert ("/" not in src and "\\" not in src or src == site_dir
                    or src.startswith(str(paths.site_state("abc123def456")))), vol
            assert "docker.sock" not in vol
    app = doc["services"]["app"]
    assert app["mem_limit"] == "512m" and app["cpus"] == 1.0
    assert app["environment"]["FOO"] == "bar"
    if t in ("static", "node", "python"):
        assert app["user"] == "10001:10001"
    if db:
        assert doc["services"]["db"]["networks"] == ["backend"]
        assert doc["networks"]["backend"]["internal"] is True


def test_magento_services():
    doc = apptypes.compose(spec("magento", True))
    assert {"app", "db", "cron", "opensearch", "valkey"} <= set(doc["services"])


def test_dockerfile_maps_uid():
    df = apptypes.dockerfile(spec("php", True))
    assert "set-id www-data 10001:10001" in df
    assert df.strip().endswith("USER www-data")
    assert apptypes.dockerfile(spec("node")) is None


def test_caddy_block():
    out = apptypes.caddy_block(spec("static"))
    assert out.splitlines()[1] == "shop.example.com {"
    assert "reverse_proxy 127.0.0.1:20005" in out


def test_static_nginx_conf_webroot():
    conf = apptypes.nginx_static_conf(spec("static", webroot="dist"))
    assert "root /site/app/dist;" in conf
