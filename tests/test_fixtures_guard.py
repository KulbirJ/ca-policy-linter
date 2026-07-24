"""CI guard: committed fixtures must be synthetic, never a real capture.

Fails closed. Decision D3 gitignores real snapshots, but nothing stops a real
tenant capture being dropped into tests/fixtures/. This test enforces the
synthetic marker so a real capture can never reach a public git history via
the fixtures folder - the technical control in front of the process rule.
"""

import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


def test_every_fixture_snapshot_is_synthetic():
    offenders = []
    for path in FIXTURES.glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        tenant_ref = str(data.get("tenant_ref", ""))
        if not tenant_ref.startswith("SYNTHETIC-"):
            offenders.append(f"{path.name}: tenant_ref={tenant_ref!r}")
    assert not offenders, (
        "Committed fixtures must carry a SYNTHETIC- tenant_ref "
        f"(possible real capture): {offenders}"
    )
