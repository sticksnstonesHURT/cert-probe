"""Generate the canonical, version-controlled OpenAPI snapshot."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT_PATH = REPO_ROOT / "docs" / "openapi.json"
APPLICATION_ENV_PREFIX = "TLS_CHECKER_"


def scrub_application_environment() -> None:
    """Remove inherited service configuration from this generator process."""
    for name in [key for key in os.environ if key.startswith(APPLICATION_ENV_PREFIX)]:
        del os.environ[name]


def render_snapshot(document: Mapping[str, Any]) -> str:
    """Render a generated OpenAPI document using the canonical snapshot format."""
    return (
        json.dumps(
            document,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    )


def load_openapi_document() -> dict[str, Any]:
    """Generate the OpenAPI document from explicit default application settings.

    Imports are deliberately local so importing this module neither constructs the
    production application nor reads or mutates service configuration. Callers must
    scrub ``TLS_CHECKER_*`` variables first; ``main()`` does so in the dedicated
    generator process before importing the application.
    """
    from app.config import Settings
    from app.main import create_app

    return create_app(Settings()).openapi()


def write_snapshot(document: Mapping[str, Any], destination: Path) -> None:
    """Serialize and atomically replace ``destination`` with the canonical snapshot."""
    rendered = render_snapshot(document)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(rendered)
        temp_path.chmod(0o644)
        os.replace(temp_path, destination)
    except BaseException:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise


def main() -> int:
    """Scrub inherited service configuration, generate, and atomically write the snapshot."""
    scrub_application_environment()
    try:
        document = load_openapi_document()
        write_snapshot(document, SNAPSHOT_PATH)
    except Exception as exc:
        print(
            f"OpenAPI snapshot generation failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1
    try:
        shown_path = SNAPSHOT_PATH.relative_to(REPO_ROOT)
    except ValueError:
        shown_path = SNAPSHOT_PATH
    print(f"Wrote OpenAPI snapshot to {shown_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
