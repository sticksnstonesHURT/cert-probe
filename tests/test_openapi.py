"""Task 2E: canonical OpenAPI snapshot regression and generator safety tests."""

from __future__ import annotations

import copy
import difflib
import importlib.util
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol, cast
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import app.main as main_module
from app.config import Settings
from app.main import create_app
from app.version import APP_VERSION

REPO_ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT_PATH = REPO_ROOT / "docs" / "openapi.json"


class _SnapshotModule(Protocol):
    def render_snapshot(self, document: Mapping[str, Any]) -> str: ...

    def write_snapshot(self, document: Mapping[str, Any], destination: Path) -> None: ...

    def main(self) -> int: ...


def _load_snapshot_module() -> _SnapshotModule:
    module_path = REPO_ROOT / "tools" / "openapi_snapshot.py"
    spec = importlib.util.spec_from_file_location("openapi_snapshot_test_module", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load OpenAPI generator module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(_SnapshotModule, module)


openapi_snapshot = _load_snapshot_module()
SNAPSHOT_GUIDANCE = (
    "OpenAPI snapshot differs from the generated application contract.\n"
    "Review the changes and run `make openapi` if the change is intentional."
)
SUBPROCESS_TIMEOUT_SECONDS = 30


def _generated_document() -> dict[str, Any]:
    return create_app(Settings()).openapi()


def _compare_snapshot(generated_document: Mapping[str, Any], snapshot_path: Path) -> None:
    if not snapshot_path.is_file():
        raise AssertionError(
            f"OpenAPI snapshot is missing: {snapshot_path}\nGenerate it with `make openapi`."
        )
    generated = openapi_snapshot.render_snapshot(generated_document)
    generated_bytes = generated.encode("utf-8")
    expected_bytes = snapshot_path.read_bytes()
    if generated_bytes == expected_bytes:
        return

    expected_text = expected_bytes.decode("utf-8", errors="replace")
    diff = "".join(
        difflib.unified_diff(
            expected_text.splitlines(keepends=True),
            generated.splitlines(keepends=True),
            fromfile=str(snapshot_path),
            tofile="generated OpenAPI schema",
        )
    )
    raise AssertionError(f"{SNAPSHOT_GUIDANCE}\nSnapshot: {snapshot_path}\n\n{diff}")


def test_openapi_matches_committed_snapshot() -> None:
    _compare_snapshot(_generated_document(), SNAPSHOT_PATH)


def test_missing_snapshot_fails_with_actionable_diagnostics(tmp_path: Path) -> None:
    missing = tmp_path / "openapi.json"

    with pytest.raises(AssertionError) as excinfo:
        _compare_snapshot(_generated_document(), missing)

    message = str(excinfo.value)
    assert str(missing) in message
    assert "missing" in message.lower()
    assert "make openapi" in message
    assert not missing.exists()


def test_drifted_snapshot_fails_with_readable_unified_diff(tmp_path: Path) -> None:
    generated = _generated_document()
    drifted = copy.deepcopy(generated)
    del drifted["paths"]["/v1/check"]["post"]["responses"]["413"]
    drifted_path = tmp_path / "drifted-openapi.json"
    drifted_path.write_bytes(openapi_snapshot.render_snapshot(drifted).encode("utf-8"))
    before = drifted_path.read_bytes()

    with pytest.raises(AssertionError) as excinfo:
        _compare_snapshot(generated, drifted_path)

    message = str(excinfo.value)
    assert "make openapi" in message
    assert "---" in message and "+++" in message
    assert "@@" in message
    assert '"413"' in message
    assert drifted_path.read_bytes() == before


def test_openapi_generation_is_deterministic() -> None:
    first = openapi_snapshot.render_snapshot(create_app(Settings()).openapi())
    second = openapi_snapshot.render_snapshot(create_app(Settings()).openapi())

    assert first == second
    assert first.endswith("\n")
    assert not first.endswith("\n\n")
    assert "\r" not in first
    assert not first.startswith("\ufeff")
    assert all(line == line.rstrip() for line in first.splitlines())


def test_openapi_version_matches_app_version() -> None:
    assert _generated_document()["info"]["version"] == APP_VERSION


def test_version_only_change_affects_only_info_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline = _generated_document()
    monkeypatch.setattr(main_module, "APP_VERSION", "99.99.99-test")
    synthetic = _generated_document()

    assert synthetic["info"]["version"] == "99.99.99-test"
    baseline_without = copy.deepcopy(baseline)
    synthetic_without = copy.deepcopy(synthetic)
    baseline_without["info"].pop("version")
    synthetic_without["info"].pop("version")
    assert synthetic_without == baseline_without

    monkeypatch.undo()
    assert main_module.APP_VERSION == APP_VERSION
    assert _generated_document()["info"]["version"] == APP_VERSION


def test_openapi_documents_probe_responses() -> None:
    spec = _generated_document()

    health = spec["paths"]["/health"]["get"]["responses"]
    assert set(health) == {"200"}
    health_schema = health["200"]["content"]["application/json"]["schema"]
    assert health_schema["type"] == "object"
    assert health_schema["additionalProperties"] == {"type": "string"}

    ready = spec["paths"]["/ready"]["get"]["responses"]
    assert set(ready) == {"200", "503"}
    ready_schema = ready["200"]["content"]["application/json"]["schema"]
    assert ready_schema["type"] == "object"
    assert ready_schema["additionalProperties"] == {"type": "string"}

    draining = ready["503"]
    assert "headers" not in draining or "Retry-After" not in draining.get("headers", {})
    schema = draining["content"]["application/json"]["schema"]
    assert "$ref" not in schema
    assert schema["type"] == "object"
    assert schema["properties"] == {"status": {"type": "string", "enum": ["draining"]}}
    assert schema["required"] == ["status"]
    assert schema["additionalProperties"] is False


def test_served_openapi_matches_generated_contract() -> None:
    generated = _generated_document()
    with TestClient(create_app(Settings())) as client:
        response = client.get("/openapi.json")

    assert response.status_code == 200
    assert response.json() == generated


def test_pure_renderer_does_not_mutate_input_or_environment() -> None:
    document = _generated_document()
    original = copy.deepcopy(document)
    before_env = dict(os.environ)

    rendered = openapi_snapshot.render_snapshot(document)

    assert document == original
    assert dict(os.environ) == before_env
    assert rendered.endswith("\n")


def test_generator_import_does_not_construct_app_or_mutate_environment() -> None:
    script = (
        "import os\n"
        "import sys\n"
        "before = dict(os.environ)\n"
        "import tools.openapi_snapshot as snapshot\n"
        "assert 'app.main' not in sys.modules\n"
        "assert dict(os.environ) == before\n"
        "assert hasattr(snapshot, 'render_snapshot')\n"
        "print('IMPORT_OK')\n"
    )
    env = os.environ.copy()
    env.update(
        {
            "TLS_CHECKER_CORS_ORIGINS": "*",
            "TLS_CHECKER_LOG_LEVEL": "LOUD",
        }
    )
    completed = subprocess.run(  # noqa: S603  # Current interpreter runs a test-owned script.
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT_SECONDS,
        check=False,
    )

    assert completed.returncode == 0, (
        f"generator import probe failed with exit {completed.returncode}\n"
        f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
    )
    assert "IMPORT_OK" in completed.stdout


def test_generator_scrubs_invalid_inherited_environment(tmp_path: Path) -> None:
    target = tmp_path / "openapi.json"
    script = (
        "import pathlib\n"
        "import tools.openapi_snapshot as snapshot\n"
        f"snapshot.SNAPSHOT_PATH = pathlib.Path({str(target)!r})\n"
        "raise SystemExit(snapshot.main())\n"
    )
    env = os.environ.copy()
    env.update(
        {
            "TLS_CHECKER_CORS_ORIGINS": "*",
            "TLS_CHECKER_LOG_LEVEL": "LOUD",
        }
    )
    completed = subprocess.run(  # noqa: S603  # Current interpreter runs a test-owned script.
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT_SECONDS,
        check=False,
    )

    assert completed.returncode == 0, (
        f"generator failed with invalid inherited environment (exit {completed.returncode})\n"
        f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
    )
    assert "Wrote OpenAPI snapshot to" in completed.stdout
    assert target.read_bytes() == SNAPSHOT_PATH.read_bytes()


def test_failed_snapshot_replacement_preserves_destination_and_cleans_temp(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "openapi.json"
    previous = "previous valid snapshot\n"
    destination.write_text(previous, encoding="utf-8")

    with patch.object(os, "replace", side_effect=OSError("replace failed")):
        with pytest.raises(OSError, match="replace failed"):
            openapi_snapshot.write_snapshot(_generated_document(), destination)

    assert destination.read_text(encoding="utf-8") == previous
    assert sorted(tmp_path.iterdir()) == [destination]
