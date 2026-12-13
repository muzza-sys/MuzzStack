"""Docker Compose generation for each supported application type.

Compose files are emitted as JSON (valid YAML), so no user-supplied value can
break out of its field. Generated files live in root-only agent state; clients
never get to edit them, which is what stops a client from mounting the host
filesystem or running privileged containers.
"""

from __future__ import annotations

from typing import Any

from . import paths

LOGGING = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}

DEFAULTS: dict[str, dict[str, Any]] = {
    "static": {"webroot": "", "port": 8080},
    "php": {"webroot": "public", "php_version": "8.3", "port": 8080},
    "magento": {"webroot": "pub", "php_version": "8.3", "port": 8080},
    "node": {
        "node_version": "22",
        "install_cmd": "npm ci --omit=dev || npm install --omit=dev",
        "start_cmd": "npm start",
        "port": 3000,
    },
    "python": {
        "python_version": "3.12",
        "install_cmd": "python -m venv .venv && .venv/bin/pip install --no-cache-dir -r requirements.txt",
        "start_cmd": "gunicorn --bind 0.0.0.0:8000 --workers 2 app:app",
        "port": 8000,
    },
}

PHP_EXTENSIONS = {
    "php": "bcmath exif gd intl mysqli",
    "magento": "bcmath gd intl soap xsl sockets ftp",
}


def _hardened(**extra: Any) -> dict[str, Any]:
    svc: dict[str, Any] = {
        "restart": "unless-stopped",
        "security_opt": ["no-new-privileges:true"],
        "cap_drop": ["ALL"],
        "pids_limit": 512,
        "logging": LOGGING,
    }
    svc.update(extra)
    return svc


def dockerfile(spec: dict) -> str | None:
    """Per-site PHP image: remaps www-data to the client's UID/GID so files
    written by the app belong to the client and are editable over SFTP."""
    t = spec["type"]
    if t not in ("php", "magento"):
        return None
    ver = spec["options"].get("php_version", DEFAULTS[t]["php_version"])
    uid, gid = spec["uid"], spec["gid"]
    return (
        f"FROM serversideup/php:{ver}-fpm-nginx\n"
        "USER root\n"
        f"RUN install-php-extensions {PHP_EXTENSIONS[t]}\n"
        f"RUN docker-php-serversideup-set-id www-data {uid}:{gid} && \\\n"
        f"    docker-php-serversideup-set-file-permissions --owner {uid}:{gid} --service nginx\n"
        "USER www-data\n"
    )


def compose(spec: dict) -> dict[str, Any]:
    t = spec["type"]
    opts = {**DEFAULTS[t], **{k: v for k, v in spec["options"].items() if v not in (None, "")}}
    uid, gid = spec["uid"], spec["gid"]
    user = f"{uid}:{gid}"
    # Mount the whole site directory (its path is fully root-controlled) rather
    # than the client-owned app/ folder: a client replacing app/ with a symlink
    # then only resolves *inside* the container, never on the host.
    sdir = str(paths.site_dir(spec["owner"], spec["name"]))
    mem = int(spec["limits"]["memory_mb"])
    cpus = float(spec["limits"]["cpus"])
    host_port = int(spec["port"])
    has_db = bool(spec.get("db"))

    env: dict[str, str] = {}
    if has_db:
        db = spec["db"]
        env.update({
            "DB_HOST": "db",
            "DB_PORT": "3306",
            "DB_NAME": db["name"],
            "DB_USER": db["user"],
            "DB_PASSWORD": db["password"],
        })

    services: dict[str, Any] = {}
    app_port = opts["port"]

    if t == "static":
        app = _hardened(
            image="nginxinc/nginx-unprivileged:stable-alpine",
            user=user,
            read_only=True,
            tmpfs=["/tmp:size=64m"],
            volumes=[
                f"{sdir}:/site:ro",
                f"{paths.site_state(spec['id'])}/nginx.conf:/etc/nginx/conf.d/default.conf:ro",
            ],
        )
    elif t in ("php", "magento"):
        env.update({
            "NGINX_WEBROOT": f"/var/www/site/app/{opts['webroot']}".rstrip("/"),
            "PHP_OPCACHE_ENABLE": "1",
            "SSL_MODE": "off",
            "PHP_MEMORY_LIMIT": "2G" if t == "magento" else "256M",
            "PHP_MAX_EXECUTION_TIME": "300",
            "PHP_UPLOAD_MAX_FILE_SIZE": "64M",
            "PHP_POST_MAX_SIZE": "64M",
        })
        if t == "magento":
            env.update({
                "OPENSEARCH_HOST": "opensearch",
                "OPENSEARCH_PORT": "9200",
                "REDIS_HOST": "valkey",
                "REDIS_PORT": "6379",
            })
        app = _hardened(
            build={"context": str(paths.site_state(spec["id"]) / "build"), "pull": True},
            image=f"muzzstack/site-{spec['id']}:latest",
            working_dir="/var/www/site/app",
            volumes=[f"{sdir}:/var/www/site"],
        )
    elif t == "node":
        env.update({"PORT": str(app_port), "NODE_ENV": "production", "HOME": "/tmp",
                    "NPM_CONFIG_CACHE": "/tmp/.npm", "NPM_CONFIG_UPDATE_NOTIFIER": "false"})
        cmd = f"{opts['install_cmd']} && exec {opts['start_cmd']}" if opts.get("install_cmd") else f"exec {opts['start_cmd']}"
        app = _hardened(
            image=f"node:{opts['node_version']}-slim",
            user=user,
            working_dir="/site/app",
            command=["sh", "-c", cmd],
            volumes=[f"{sdir}:/site"],
        )
    elif t == "python":
        env.update({"PORT": str(app_port), "HOME": "/tmp", "PYTHONUNBUFFERED": "1",
                    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                    "PATH": "/site/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"})
        cmd = f"{opts['install_cmd']} && exec {opts['start_cmd']}" if opts.get("install_cmd") else f"exec {opts['start_cmd']}"
        app = _hardened(
            image=f"python:{opts['python_version']}-slim",
            user=user,
            working_dir="/site/app",
            command=["sh", "-c", cmd],
            volumes=[f"{sdir}:/site"],
        )
    else:  # pragma: no cover - validated earlier
        raise ValueError(t)

    # Client-defined variables last, so they can override defaults.
    env.update(spec["options"].get("env") or {})
    app.update({
        "environment": env,
        "mem_limit": f"{mem}m",
        "cpus": cpus,
        "ports": [f"127.0.0.1:{host_port}:{app_port}"],
        "networks": ["backend", "egress"] if (has_db or t == "magento") else ["egress"],
    })
    services["app"] = app

    if has_db:
        db = spec["db"]
        services["db"] = _hardened(
            image="mariadb:11.4",
            cap_add=["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"],
            environment={
                "MARIADB_DATABASE": db["name"],
                "MARIADB_USER": db["user"],
                "MARIADB_PASSWORD": db["password"],
                "MARIADB_ROOT_PASSWORD": db["root_password"],
                "MARIADB_AUTO_UPGRADE": "1",
            },
            volumes=["dbdata:/var/lib/mysql"],
            mem_limit="1024m" if t == "magento" else "512m",
            networks=["backend"],
            healthcheck={
                "test": ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"],
                "interval": "10s", "timeout": "5s", "retries": 10, "start_period": "30s",
            },
        )
        app["depends_on"] = {"db": {"condition": "service_healthy"}}

    if t == "magento":
        services["cron"] = _hardened(
            image=f"muzzstack/site-{spec['id']}:latest",
            environment=env,
            volumes=[f"{sdir}:/var/www/site"],
            working_dir="/var/www/site/app",
            command=["sh", "-c",
                     "while true; do [ -f bin/magento ] && php bin/magento cron:run >/dev/null; sleep 60; done"],
            mem_limit="1024m",
            networks=["backend", "egress"],
            depends_on=["app"],
        )
        services["opensearch"] = _hardened(
            image="opensearchproject/opensearch:2",
            environment={
                "discovery.type": "single-node",
                "DISABLE_SECURITY_PLUGIN": "true",
                "DISABLE_INSTALL_DEMO_CONFIG": "true",
                "OPENSEARCH_JAVA_OPTS": "-Xms512m -Xmx512m",
            },
            ulimits={"memlock": {"soft": -1, "hard": -1}, "nofile": {"soft": 65536, "hard": 65536}},
            volumes=["osdata:/usr/share/opensearch/data"],
            mem_limit="1280m",
            networks=["backend"],
        )
        services["valkey"] = _hardened(
            image="valkey/valkey:8-alpine",
            cap_add=["CHOWN", "SETGID", "SETUID"],
            command=["valkey-server", "--save", "", "--appendonly", "no", "--maxmemory", "200mb",
                     "--maxmemory-policy", "allkeys-lru"],
            mem_limit="256m",
            networks=["backend"],
        )

    doc: dict[str, Any] = {
        "name": f"ms-{spec['id']}",
        "services": services,
        "networks": {
            "backend": {"internal": True},
            "egress": {},
        },
    }
    vols = {}
    if has_db:
        vols["dbdata"] = {}
    if t == "magento":
        vols["osdata"] = {}
    if vols:
        doc["volumes"] = vols
    return doc


def nginx_static_conf(spec: dict) -> str:
    webroot = ("/site/app/" + (spec["options"].get("webroot") or "")).rstrip("/")
    return (
        "server {\n"
        "    listen 8080;\n"
        "    server_name _;\n"
        "    server_tokens off;\n"
        f"    root {webroot};\n"
        "    index index.html index.htm;\n"
        "    disable_symlinks if_not_owner;\n"
        "    location ~ /\\.(?!well-known) { deny all; }\n"
        "    location / { try_files $uri $uri/ =404; }\n"
        "}\n"
    )


def caddy_block(spec: dict) -> str:
    """Caddy site block. Domains are strictly validated before reaching here."""
    hosts = ", ".join(spec["domains"])
    sid = spec["id"]
    return (
        f"# MuzzStack site {sid} - generated, do not edit\n"
        f"{hosts} {{\n"
        "\tencode zstd gzip\n"
        "\theader {\n"
        "\t\t-Server\n"
        "\t\tStrict-Transport-Security \"max-age=31536000\"\n"
        "\t\tX-Content-Type-Options \"nosniff\"\n"
        "\t\tReferrer-Policy \"strict-origin-when-cross-origin\"\n"
        "\t}\n"
        f"\treverse_proxy 127.0.0.1:{int(spec['port'])}\n"
        "\tlog {\n"
        f"\t\toutput file /var/log/caddy/site-{sid}.log {{\n"
        "\t\t\troll_size 10MiB\n"
        "\t\t\troll_keep 5\n"
        "\t\t}\n"
        "\t}\n"
        "}\n"
    )
