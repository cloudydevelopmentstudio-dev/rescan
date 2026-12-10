"""HTTP API: auth, upload limits, caching by hash, custom rules, admin separation."""
import hashlib

import pytest
from builders import build_pe
from fastapi.testclient import TestClient

from rescan.api import create_app

USER = "user-key-0123456789abcdefghij"
ADMIN = "admin-key-0123456789abcdefghi"


@pytest.fixture
def client():
    app = create_app(":memory:", api_keys=[USER], admin_keys=[ADMIN], max_bytes=256 * 1024, rate_per_minute=1000)
    return TestClient(app)


def upload(c, data: bytes, key=USER, **params):
    return c.post("/v1/scans", files={"file": ("sample.bin", data)}, headers={"x-api-key": key}, params=params)


def test_requires_a_valid_key(client):
    assert client.post("/v1/scans", files={"file": ("a", b"x")}).status_code == 401
    assert upload(client, b"x", key="wrong-key-wrong-key-wrong-key").status_code == 401
    assert client.get("/healthz").status_code == 200


def test_scan_then_cached_then_forced_rescan(client):
    sample = build_pe(imports={"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]})
    first = upload(client, sample)
    assert first.status_code == 201 and first.json()["cached"] is False
    sha = hashlib.sha256(sample).hexdigest()
    assert first.json()["sha256"] == sha and first.json()["format"] == "pe"
    second = upload(client, sample)
    assert second.status_code == 200 and second.json()["cached"] is True
    assert upload(client, sample, rescan="true").status_code == 201
    assert client.get(f"/v1/scans/{sha}", headers={"x-api-key": USER}).json()["sha256"] == sha
    assert client.get("/v1/scans", headers={"x-api-key": USER}).json()[0]["sha256"] == sha


def test_limits_and_validation(client):
    assert upload(client, b"").status_code == 422
    assert upload(client, b"A" * (300 * 1024)).status_code == 413
    assert client.get("/v1/scans/not-a-hash", headers={"x-api-key": USER}).status_code == 422
    assert client.get("/v1/scans/" + "0" * 64, headers={"x-api-key": USER}).status_code == 404


def test_custom_rules_are_admin_only_and_validated(client):
    rule = {"name": "acme_marker", "severity": "high", "description": "internal red-team marker", "patterns": {"m": {"text": "ACME-REDTEAM"}}}
    assert client.post("/v1/rules", json=rule, headers={"x-api-key": USER}).status_code == 403
    assert client.post("/v1/rules", json={**rule, "patterns": {"m": {"regex": "(a)\\1"}}}, headers={"x-api-key": ADMIN}).status_code == 422
    assert client.post("/v1/rules", json={**rule, "name": "upx_packer"}, headers={"x-api-key": ADMIN}).status_code == 409
    assert client.post("/v1/rules", json=rule, headers={"x-api-key": ADMIN}).status_code == 201
    report = upload(client, b"payload ACME-REDTEAM payload").json()
    assert any(m["rule"] == "acme_marker" for m in report["rule_matches"])
    assert client.delete("/v1/rules/acme_marker", headers={"x-api-key": ADMIN}).status_code == 204
    assert client.delete("/v1/rules/acme_marker", headers={"x-api-key": ADMIN}).status_code == 404


def test_rate_limit():
    c = TestClient(create_app(":memory:", api_keys=[USER], rate_per_minute=3))
    codes = [upload(c, b"sample %d" % i).status_code for i in range(5)]
    assert codes[:3] == [201, 201, 201] and codes[3:] == [429, 429]


def test_security_headers(client):
    h = client.get("/healthz").headers
    assert h["x-content-type-options"] == "nosniff" and "default-src 'none'" in h["content-security-policy"]
