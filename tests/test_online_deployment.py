"""Static checks for the example online portal deployment configuration."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_nginx_binds_only_to_the_tailnet_placeholder_and_overwrites_proxy_headers():
    config = (ROOT / "deploy/online-portal/nginx.conf").read_text(encoding="utf-8")

    assert "listen 100.64.0.10:443 ssl;" in config
    assert "0.0.0.0" not in config
    assert "listen 80" not in config
    assert "proxy_pass http://127.0.0.1:8443;" in config
    assert "proxy_set_header Host portal.example.test;" in config
    assert "proxy_set_header X-Forwarded-Proto https;" in config
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in config
    assert "$proxy_add_x_forwarded_for" not in config
    assert "$http_host" not in config
    assert "client_max_body_size 16k;" in config
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in config
    assert "ssl_session_tickets off;" in config


def test_systemd_service_is_unprivileged_and_has_only_private_persistent_storage():
    service = (ROOT / "deploy/online-portal/recon-online-portal.service").read_text(encoding="utf-8")

    assert "User=recon-cockpit" in service
    assert "ExecStart=/opt/recon-cockpit/.venv/bin/python -m recon_cockpit.portal.online serve --public-host portal.example.test --port 8443" in service
    assert "StateDirectory=recon-cockpit" in service
    assert "StateDirectoryMode=0700" in service
    assert "ReadWritePaths=/var/lib/recon-cockpit" in service
    assert "ProtectSystem=strict" in service
    assert "ProtectHome=true" in service
    assert "NoNewPrivileges=true" in service
    assert "CapabilityBoundingSet=\n" in service
    assert "AmbientCapabilities=\n" in service
    assert "/bin/sh" not in service
    assert "/bin/bash" not in service
