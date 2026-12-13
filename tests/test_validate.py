import pytest

from muzzstack.common import validate as v


@pytest.mark.parametrize("d", ["example.com", "www.shop.example.co.uk", "xn--bcher-kva.example"])
def test_domain_ok(d):
    assert v.domain(d) == d


@pytest.mark.parametrize("d", [
    "localhost", "exa mple.com", "-bad.com", "a..b.com", "1.2.3.4", "*.example.com",
    "example.com\n{ }", "example.com {", "x" * 64 + ".com", "ex_ample.com",
])
def test_domain_bad(d):
    with pytest.raises(v.ValidationError):
        v.domain(d)


def test_domains_dedupe_and_split():
    assert v.domains("A.com, a.com\nb.com") == ["a.com", "b.com"]


@pytest.mark.parametrize("p", ["..", "../etc", "a/../../b", "a/./b", "/abs/../x", "a b", "a;b"])
def test_rel_path_rejects_traversal(p):
    with pytest.raises(v.ValidationError):
        v.rel_path(p)


def test_rel_path_ok():
    assert v.rel_path("/public/") == "public"
    assert v.rel_path("web/dist") == "web/dist"
    assert v.rel_path("") == ""


@pytest.mark.parametrize("n", ["Abc", "a", "1abc", "ab_c", "root!", "a" * 30])
def test_username_bad(n):
    with pytest.raises(v.ValidationError):
        v.username(n)


def test_env_parsing():
    assert v.env("A=1\n# c\nB_2=x=y\n") == {"A": "1", "B_2": "x=y"}
    with pytest.raises(v.ValidationError):
        v.env("lower=1")
    with pytest.raises(v.ValidationError):
        v.env("NOEQUALS")


def test_command_single_line():
    with pytest.raises(v.ValidationError):
        v.command("npm start\nrm -rf /")


def test_ssh_keys():
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@host"
    assert v.ssh_keys(key) == [key]
    with pytest.raises(v.ValidationError):
        v.ssh_keys('command="/bin/sh" ' + key)


def test_sql_file():
    assert v.sql_file("dump.sql.gz") == "dump.sql.gz"
    for bad in ["../x.sql", "a/b.sql", "x.txt", ".sql"]:
        with pytest.raises(v.ValidationError):
            v.sql_file(bad)
