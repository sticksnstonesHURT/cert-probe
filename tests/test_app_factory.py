"""Task 2D: environment-backed application factory regression tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULT_PREFIX = "FACTORY_TEST_RESULT="
SUBPROCESS_TIMEOUT_SECONDS = 30

POSITIVE_ENV = {
    "TLS_CHECKER_DNS_TIMEOUT": "4",
    "TLS_CHECKER_CONNECT_TIMEOUT": "6",
    "TLS_CHECKER_TLS_HANDSHAKE_TIMEOUT": "7",
    "TLS_CHECKER_OVERALL_DEADLINE": "12",
    "TLS_CHECKER_RATE_LIMIT_PER_MINUTE": "30",
    "TLS_CHECKER_RATE_LIMIT_BURST": "2",
    "TLS_CHECKER_MAX_CONCURRENT_INSPECTIONS": "1",
    "TLS_CHECKER_CORS_ORIGINS": "https://ui.example",
    "TLS_CHECKER_ENABLE_DOCS": "1",
    "TLS_CHECKER_LOG_LEVEL": "WARNING",
}

POSITIVE_SCRIPT = r"""
import json
import logging
from unittest.mock import patch

from fastapi.testclient import TestClient

import app.main as main_module
from app.abuse import CONCURRENCY_RETRY_AFTER_SECONDS
from app.checker import CheckResult
from app.config import Settings, get_settings

EXPECTED_ORIGIN = "https://ui.example"
VERIFIED = CheckResult(hostname="example.com", verified=True, hostname_verified=True)

settings = get_settings()
assert settings.dns_timeout_seconds == 4.0
assert settings.connect_timeout_seconds == 6.0
assert settings.tls_handshake_timeout_seconds == 7.0
assert settings.overall_deadline_seconds == 12.0
assert settings.rate_limit_per_minute == 30
assert settings.rate_limit_burst == 2
assert settings.max_concurrent_inspections == 1
assert settings.cors_origins == (EXPECTED_ORIGIN,)
assert settings.enable_docs is True
assert get_settings() is settings

# Module-level app.main:app
with TestClient(main_module.app) as client:
    assert client.app.state.settings is settings
    assert client.app.state.ready is True
    assert logging.getLogger("app").level == logging.WARNING
    assert logging.getLogger("app.main").getEffectiveLevel() == logging.WARNING
    assert client.get("/docs").status_code == 200
    assert client.get("/redoc").status_code == 200
    assert client.get("/openapi.json").status_code == 200

# Named environment-backed factory
factory_app = main_module.create_app_from_env()
assert factory_app is not main_module.app
with TestClient(factory_app) as client:
    assert client.app.state.settings is settings
    assert client.app.state.ready is True
    assert logging.getLogger("app").level == logging.WARNING
    assert client.get("/docs").status_code == 200
    assert client.get("/redoc").status_code == 200
    assert client.get("/openapi.json").status_code == 200

# Independent application instances and deterministic rate-limiter behaviour
app_one = main_module.create_app_from_env()
app_two = main_module.create_app_from_env()
assert app_one is not app_two
assert app_one.state.rate_limiter is not app_two.state.rate_limiter
assert app_one.state.concurrency is not app_two.state.concurrency
limiter = app_one.state.rate_limiter
assert limiter.check("synthetic-key", now=0.0).allowed is True
assert limiter.check("synthetic-key", now=0.0).allowed is True
third = limiter.check("synthetic-key", now=0.0)
assert third.allowed is False and third.retry_after == 2
one_second = limiter.check("synthetic-key", now=1.0)
assert one_second.allowed is False and one_second.retry_after == 1
two_seconds = limiter.check("synthetic-key", now=2.0)
assert two_seconds.allowed is True
assert app_two.state.rate_limiter.check("synthetic-key", now=0.0).allowed is True
assert app_one.state.concurrency.in_flight == 0
assert app_one.state.concurrency.try_acquire() is True
try:
    assert app_one.state.concurrency.in_flight == 1
    assert app_two.state.concurrency.in_flight == 0
finally:
    app_one.state.concurrency.release()
assert app_one.state.concurrency.in_flight == 0

# CORS, request context and runtime inspection settings: exactly two POSTs
cors_app = main_module.create_app_from_env()
with TestClient(cors_app) as client:
    assert client.app.state.settings is settings
    with patch("app.main.check_certificate", return_value=VERIFIED) as mock_check:
        allowed = client.post(
            "/v1/check",
            json={"hostname": "example.com"},
            headers={"Origin": EXPECTED_ORIGIN, "X-Request-ID": "factory-cors-1"},
        )
        assert allowed.status_code == 200
        assert mock_check.call_count == 1
        assert allowed.headers.get_list("Access-Control-Allow-Origin") == [EXPECTED_ORIGIN]
        assert allowed.headers.get_list("Access-Control-Expose-Headers") == [
            "Retry-After, X-Request-ID"
        ]
        assert allowed.headers.get_list("X-Request-ID") == ["factory-cors-1"]
        assert allowed.headers.get_list("X-Content-Type-Options") == ["nosniff"]
        assert allowed.headers.get_list("Referrer-Policy") == ["no-referrer"]
        assert allowed.headers.get_list("X-Frame-Options") == ["DENY"]
        captured_settings = mock_check.call_args.args[1]
        assert captured_settings is settings
        assert captured_settings is client.app.state.settings
        assert captured_settings is get_settings()
        assert captured_settings.dns_timeout_seconds == 4.0
        assert captured_settings.connect_timeout_seconds == 6.0
        assert captured_settings.tls_handshake_timeout_seconds == 7.0
        assert captured_settings.overall_deadline_seconds == 12.0
        assert captured_settings.rate_limit_per_minute == 30
        assert captured_settings.rate_limit_burst == 2
        assert captured_settings.max_concurrent_inspections == 1
        assert captured_settings.cors_origins == (EXPECTED_ORIGIN,)
        assert captured_settings.enable_docs is True

        denied = client.post(
            "/check",
            json={"hostname": "example.com"},
            headers={"Origin": "https://denied.example", "X-Request-ID": "factory-cors-2"},
        )
        assert denied.status_code == 200
        assert mock_check.call_count == 2
        assert denied.headers.get_list("Access-Control-Allow-Origin") == []
        assert denied.headers.get_list("Access-Control-Expose-Headers") == []
        assert denied.headers.get_list("X-Request-ID") == ["factory-cors-2"]
        assert denied.headers.get_list("X-Content-Type-Options") == ["nosniff"]
        assert denied.headers.get_list("Referrer-Policy") == ["no-referrer"]
        assert denied.headers.get_list("X-Frame-Options") == ["DENY"]

# HTTP-level concurrency enforcement on a fresh environment-backed application
conc_app = main_module.create_app_from_env()
with TestClient(conc_app) as client:
    guard = client.app.state.concurrency
    assert guard.in_flight == 0
    with patch("app.main.check_certificate", return_value=VERIFIED) as mock_check:
        assert guard.try_acquire() is True
        try:
            rejected = client.post("/v1/check", json={"hostname": "example.com"})
            assert rejected.status_code == 503
            assert rejected.json() == {
                "error": {
                    "kind": "capacity_exceeded",
                    "message": "inspection capacity exhausted; retry shortly",
                    "details": None,
                }
            }
            assert rejected.headers.get_list("Retry-After") == [
                str(CONCURRENCY_RETRY_AFTER_SECONDS)
            ]
            assert rejected.headers.get_list("Cache-Control") == ["no-store"]
            assert mock_check.call_count == 0
            assert guard.in_flight == 1
        finally:
            guard.release()
        assert guard.in_flight == 0
        recovered = client.post("/v1/check", json={"hostname": "example.com"})
        assert recovered.status_code == 200
        assert mock_check.call_count == 1
        assert guard.in_flight == 0

# Explicit Settings injection overrides differing environment-backed settings
injected = Settings(
    dns_timeout_seconds=2.5,
    connect_timeout_seconds=2.5,
    tls_handshake_timeout_seconds=2.5,
    overall_deadline_seconds=9.0,
    cors_origins=("https://explicit.example",),
    enable_docs=False,
    rate_limit_per_minute=5,
    rate_limit_burst=1,
    max_concurrent_inspections=2,
)
assert injected != settings
explicit_app = main_module.create_app(injected)
with TestClient(explicit_app) as client:
    assert client.app.state.settings is injected
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 200
    assert logging.getLogger("app").level == logging.WARNING
    allowed_health = client.get(
        "/health", headers={"Origin": "https://explicit.example"}
    )
    assert allowed_health.headers.get_list("Access-Control-Allow-Origin") == [
        "https://explicit.example"
    ]
    assert allowed_health.headers.get_list("Access-Control-Expose-Headers") == [
        "Retry-After, X-Request-ID"
    ]
    denied_health = client.get("/health", headers={"Origin": EXPECTED_ORIGIN})
    assert denied_health.headers.get_list("Access-Control-Allow-Origin") == []
    assert denied_health.headers.get_list("Access-Control-Expose-Headers") == []
    with patch("app.main.check_certificate", return_value=VERIFIED) as mock_check:
        inspected = client.post(
            "/v1/check",
            json={"hostname": "example.com"},
            headers={"Origin": "https://explicit.example"},
        )
        assert inspected.status_code == 200
        assert mock_check.call_count == 1
        captured = mock_check.call_args.args[1]
        assert captured is injected
        assert captured.dns_timeout_seconds == 2.5
        assert captured.connect_timeout_seconds == 2.5
        assert captured.tls_handshake_timeout_seconds == 2.5
        assert captured.overall_deadline_seconds == 9.0

print("FACTORY_TEST_RESULT=" + json.dumps({"ok": True}))
"""

DEFAULT_SCRIPT = r"""
import json
import logging

from fastapi.testclient import TestClient

import app.main as main_module
from app.config import get_settings

settings = get_settings()
assert settings.dns_timeout_seconds == 3.0
assert settings.connect_timeout_seconds == 5.0
assert settings.tls_handshake_timeout_seconds == 5.0
assert settings.overall_deadline_seconds == 10.0
assert settings.rate_limit_per_minute == 60
assert settings.rate_limit_burst == 10
assert settings.max_concurrent_inspections == 8
assert settings.cors_origins == ()
assert settings.enable_docs is False
assert get_settings() is settings

for application in (main_module.app, main_module.create_app_from_env()):
    with TestClient(application) as client:
        assert client.app.state.settings is settings
        assert client.app.state.ready is True
        assert logging.getLogger("app").level == logging.INFO
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 200
        response = client.get("/health", headers={"Origin": "https://ui.example"})
        assert response.headers.get_list("Access-Control-Allow-Origin") == []
        assert response.headers.get_list("Access-Control-Expose-Headers") == []

print("FACTORY_TEST_RESULT=" + json.dumps({"ok": True}))
"""

INVALID_CORS_SCRIPT = r"""
import json

from app.config import ConfigError

try:
    import app.main  # noqa: F401
except ConfigError as exc:
    message = str(exc)
    assert "TLS_CHECKER_CORS_ORIGINS" in message, message
    assert "wildcard" in message.lower(), message
    print(
        "FACTORY_TEST_RESULT="
        + json.dumps(
            {
                "ok": True,
                "stage": "import_or_construction",
                "exception_type": type(exc).__name__,
                "message": message,
            }
        )
    )
except Exception as exc:
    raise AssertionError(f"unexpected {type(exc).__name__}: {exc}") from exc
else:
    raise AssertionError("expected ConfigError during import/application construction")
"""

INVALID_LOGGING_SCRIPT = r"""
import json

from fastapi.testclient import TestClient

import app.main as main_module

application = main_module.create_app_from_env()
assert application is not None

try:
    with TestClient(application):
        pass
except ValueError as exc:
    message = str(exc)
    assert "invalid log level" in message, message
    assert "LOUD" in message, message
    print(
        "FACTORY_TEST_RESULT="
        + json.dumps(
            {
                "ok": True,
                "stage": "lifespan",
                "exception_type": type(exc).__name__,
                "message": message,
            }
        )
    )
except Exception as exc:
    raise AssertionError(f"unexpected {type(exc).__name__}: {exc}") from exc
else:
    raise AssertionError("expected ValueError during lifespan startup")
"""

INCOMPLETE_TEST_MODE_SCRIPT = r"""
import json

from app.config import ConfigError

try:
    import app.main  # noqa: F401
except ConfigError as exc:
    message = str(exc)
    assert "TLS_CHECKER_TEST_MODE" in message, message
    assert "TLS_CHECKER_FIXTURE_HOSTNAME" in message, message
    print(
        "FACTORY_TEST_RESULT="
        + json.dumps(
            {
                "ok": True,
                "stage": "import_or_construction",
                "exception_type": type(exc).__name__,
                "message": message,
            }
        )
    )
except Exception as exc:
    raise AssertionError(f"unexpected {type(exc).__name__}: {exc}") from exc
else:
    raise AssertionError("expected ConfigError for incomplete test-mode configuration")
"""

FIXTURE_WITHOUT_TEST_MODE_SCRIPT = r"""
import json

from app.config import ConfigError

try:
    import app.main  # noqa: F401
except ConfigError as exc:
    message = str(exc)
    assert "TLS_CHECKER_FIXTURE_HOSTNAME" in message, message
    assert "TLS_CHECKER_TEST_MODE" in message, message
    print(
        "FACTORY_TEST_RESULT="
        + json.dumps(
            {
                "ok": True,
                "stage": "import_or_construction",
                "exception_type": type(exc).__name__,
                "message": message,
            }
        )
    )
except Exception as exc:
    raise AssertionError(f"unexpected {type(exc).__name__}: {exc}") from exc
else:
    raise AssertionError("expected ConfigError for fixture field without test mode")
"""

INVALID_DOCS_FLAG_SCRIPT = r"""
import json

from app.config import ConfigError

try:
    import app.main  # noqa: F401
except ConfigError as exc:
    message = str(exc)
    assert "TLS_CHECKER_ENABLE_DOCS" in message, message
    print(
        "FACTORY_TEST_RESULT="
        + json.dumps(
            {
                "ok": True,
                "stage": "import_or_construction",
                "exception_type": type(exc).__name__,
                "message": message,
            }
        )
    )
except Exception as exc:
    raise AssertionError(f"unexpected {type(exc).__name__}: {exc}") from exc
else:
    raise AssertionError("expected ConfigError for invalid documentation flag")
"""


def _child_environment(overrides: dict[str, str]) -> dict[str, str]:
    env = {name: value for name, value in os.environ.items() if not name.startswith("TLS_CHECKER_")}
    env.update(overrides)
    return env


def _run_child_scenario(script: str, overrides: dict[str, str]) -> dict[str, object]:
    try:
        completed = subprocess.run(  # noqa: S603  # Current interpreter runs a test-owned scenario.
            [sys.executable, "-c", script],
            cwd=REPO_ROOT,
            env=_child_environment(overrides),
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        pytest.fail(
            f"factory subprocess timed out after {SUBPROCESS_TIMEOUT_SECONDS}s\n"
            f"stdout:\n{exc.stdout!r}\nstderr:\n{exc.stderr!r}"
        )
    assert completed.returncode == 0, (
        f"factory subprocess failed with exit {completed.returncode}\n"
        f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
    )
    result_lines = [
        line[len(RESULT_PREFIX) :]
        for line in completed.stdout.splitlines()
        if line.startswith(RESULT_PREFIX)
    ]
    assert len(result_lines) == 1, (
        f"expected exactly one {RESULT_PREFIX} line\n"
        f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
    )
    parsed = json.loads(result_lines[0])
    assert isinstance(parsed, dict)
    assert parsed.get("ok") is True, parsed
    return parsed


def test_positive_environment_backed_construction_and_runtime_controls() -> None:
    _run_child_scenario(POSITIVE_SCRIPT, POSITIVE_ENV)


def test_scrubbed_default_environment_disables_docs_and_cors() -> None:
    _run_child_scenario(DEFAULT_SCRIPT, {})


def test_invalid_cors_origin_fails_during_construction() -> None:
    result = _run_child_scenario(INVALID_CORS_SCRIPT, {"TLS_CHECKER_CORS_ORIGINS": "*"})
    assert result["stage"] == "import_or_construction"
    assert result["exception_type"] == "ConfigError"
    assert "TLS_CHECKER_CORS_ORIGINS" in str(result["message"])


def test_invalid_logging_level_fails_during_lifespan_startup() -> None:
    result = _run_child_scenario(INVALID_LOGGING_SCRIPT, {"TLS_CHECKER_LOG_LEVEL": "LOUD"})
    assert result["stage"] == "lifespan"
    assert result["exception_type"] == "ValueError"
    assert "LOUD" in str(result["message"])


def test_incomplete_test_mode_fails_closed() -> None:
    result = _run_child_scenario(INCOMPLETE_TEST_MODE_SCRIPT, {"TLS_CHECKER_TEST_MODE": "1"})
    assert result["stage"] == "import_or_construction"
    assert result["exception_type"] == "ConfigError"
    assert "TLS_CHECKER_TEST_MODE" in str(result["message"])


def test_fixture_field_without_test_mode_fails_closed() -> None:
    result = _run_child_scenario(
        FIXTURE_WITHOUT_TEST_MODE_SCRIPT,
        {"TLS_CHECKER_FIXTURE_HOSTNAME": "tls-fixture"},
    )
    assert result["stage"] == "import_or_construction"
    assert result["exception_type"] == "ConfigError"
    assert "TLS_CHECKER_FIXTURE_HOSTNAME" in str(result["message"])


def test_invalid_documentation_flag_fails_closed() -> None:
    result = _run_child_scenario(INVALID_DOCS_FLAG_SCRIPT, {"TLS_CHECKER_ENABLE_DOCS": "0"})
    assert result["stage"] == "import_or_construction"
    assert result["exception_type"] == "ConfigError"
    assert "TLS_CHECKER_ENABLE_DOCS" in str(result["message"])
