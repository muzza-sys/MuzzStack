"""Agent dispatch tests (dry-run: no commands are executed)."""

import json

import pytest

from muzzstack.agent import paths, server, sites
from muzzstack.agent import users as agent_users


@pytest.fixture(autouse=True)
def _no_side_effects(monkeypatch):
    monkeypatch.setattr(sites, "_write_placeholder", lambda spec: None)
    monkeypatch.setattr(sites.jobs, "start", lambda kind, owner, target, fn: "0" * 16)
    monkeypatch.setattr(agent_users, "make_site_dirs",
                        lambda u, n: paths.site_dir(u, n).mkdir(parents=True, exist_ok=True))


def call(op, **args):
    return server.dispatch({"op": op, "args": args})


def test_unknown_op():
    assert call("os.system", cmd="id")["code"] == "invalid"
    assert server.dispatch("garbage")["ok"] is False


def test_create_and_owner_check():
    r = call("site.create", site_id="aaaaaaaaaaa1", owner="carol", name="blog", type="php",
             domains=["blog.example.com"], database=True, limits={"memory_mb": 256, "cpus": 0.5})
    assert r["ok"], r
    spec = json.loads((paths.site_state("aaaaaaaaaaa1") / "spec.json").read_text())
    assert spec["owner"] == "carol" and spec["db"]["password"]
    assert (paths.site_state("aaaaaaaaaaa1") / "build" / "Dockerfile").exists()

    # Wrong owner looks like a missing site
    assert call("site.info", site_id="aaaaaaaaaaa1", owner="mallory")["code"] == "not_found"
    assert call("site.info", site_id="aaaaaaaaaaa1", owner="carol")["ok"]

    # Duplicate domain across tenants is refused
    r = call("site.create", site_id="aaaaaaaaaaa2", owner="mallory", name="steal", type="static",
             domains=["blog.example.com"])
    assert r["code"] == "invalid" and "already in use" in r["error"]


def test_agent_revalidates():
    r = call("site.create", site_id="../../etc/xx", owner="carol", name="x", type="static", domains=["a.b.com"])
    assert r["code"] == "invalid"
    r = call("site.create", site_id="aaaaaaaaaaa3", owner="carol", name="ok", type="static",
             domains=["a.b.com"], options={"webroot": "../../../etc"})
    assert r["code"] == "invalid"
    r = call("site.logs", site_id="aaaaaaaaaaa1", owner="carol", service="../x")
    assert r["code"] == "invalid"
