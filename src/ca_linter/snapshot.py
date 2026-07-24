"""Snapshot data contract and file store - the evidence layer.

ARCHITECT'S BRIEFING
====================
What it does: defines what a Conditional Access snapshot IS (the tenant's
policy state plus the supporting context the rules need, captured at one
instant) and how it is written to and read back from disk. Every other
module reads a snapshot through this contract; only graph.py ever builds one
from the live tenant.

Security / design decisions embedded here:
  * The snapshot is CLIENT EVIDENCE. Policies are stored verbatim (raw Graph
    objects, no lossy normalization) so a rule written in a later week can be
    replayed against a snapshot captured today, and so the client can be
    handed the exact tenant state a report was based on.
  * `available_domains` records which data was actually collected, and
    `collection_notes` records what was NOT. A rule that depends on data we
    could not read reports "not evaluated" (see rules/base.py) instead of a
    false "pass" - this is decision D10 made honest at the data layer.
  * Snapshots are written gitignored (decision D3): CA policy JSON contains
    tenant, user and group GUIDs and named-location IP ranges - client-
    identifying material that must never enter a public git history.
  * Serialization is deterministic (policies sorted by id, keys sorted): the
    same tenant state always produces byte-identical output, so a diff of two
    snapshots is real drift, not reordering noise, and the tool cannot be
    accused of being flaky.
  * Pure file I/O and data model - no network, no secrets - so the whole
    contract is testable against fixtures with zero mocking.

60-second client explanation: "Every assessment starts by exporting your
policies to a timestamped, read-only JSON file - that file is the evidence.
The linter and the drift detector both run against that file, never against
your live tenant, so results are reproducible and you can see exactly what
state we assessed. The file also records anything we couldn't read, so a
check we couldn't run shows as 'not evaluated' rather than a clean pass."
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import __version__

SCHEMA_VERSION = 1

# The data domains a snapshot can carry. Rules declare which they need via
# `requires=`; the runner marks a rule "not evaluated" if its domain is
# absent from `available_domains`. Keep these strings stable - they are the
# contract between collectors (graph.py) and rules (rules/).
DOMAIN_POLICIES = "policies"
DOMAIN_GROUP_SIZES = "group_sizes"
DOMAIN_ROLE_NAMES = "role_names"
DOMAIN_SIGN_IN_RECENCY = "sign_in_recency"
DOMAIN_NAMED_LOCATIONS = "named_locations"
DOMAIN_ROLE_MEMBERS = "role_members"  # {roleTemplateId: [principalId]} - for CA007-B
DOMAIN_GROUP_MEMBERS = "group_members"  # {groupId: [principalId]} - for CA007-B

ALL_DOMAINS = (
    DOMAIN_POLICIES,
    DOMAIN_GROUP_SIZES,
    DOMAIN_ROLE_NAMES,
    DOMAIN_SIGN_IN_RECENCY,
    DOMAIN_NAMED_LOCATIONS,
    DOMAIN_ROLE_MEMBERS,
    DOMAIN_GROUP_MEMBERS,
)

_TIMESTAMP_FMT = "%Y%m%dT%H%M%SZ"


@dataclass
class Snapshot:
    """One point-in-time capture of a tenant's Conditional Access posture."""

    captured_utc: str  # ISO-8601, e.g. "2026-07-24T00:56:00+00:00"
    tenant_ref: str  # tenant id or a redacted label; identifying, not secret
    policies: list[dict] = field(default_factory=list)
    context: dict = field(default_factory=dict)  # role_definitions, named_locations, group_sizes
    available_domains: list[str] = field(default_factory=list)
    collection_notes: list[str] = field(default_factory=list)
    tool_version: str = __version__
    schema_version: int = SCHEMA_VERSION

    def has(self, *domains: str) -> bool:
        """True only if every named domain was successfully collected."""
        return all(d in self.available_domains for d in domains)

    def missing(self, requires: tuple[str, ...] | list[str]) -> list[str]:
        """Return the required domains that are absent, in declaration order."""
        return [d for d in requires if d not in self.available_domains]

    def to_dict(self) -> dict:
        """Serializable form; policies sorted by id for deterministic output."""
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "captured_utc": self.captured_utc,
            "tenant_ref": self.tenant_ref,
            "policy_count": len(self.policies),
            "available_domains": sorted(self.available_domains),
            "collection_notes": list(self.collection_notes),
            "policies": sorted(self.policies, key=lambda p: str(p.get("id", ""))),
            "context": self.context,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Snapshot:
        """Rebuild a Snapshot from its serialized form."""
        return cls(
            captured_utc=data["captured_utc"],
            tenant_ref=data.get("tenant_ref", ""),
            policies=list(data.get("policies", [])),
            context=dict(data.get("context", {})),
            available_domains=list(data.get("available_domains", [])),
            collection_notes=list(data.get("collection_notes", [])),
            tool_version=data.get("tool_version", ""),
            schema_version=data.get("schema_version", 0),
        )


def new_snapshot(tenant_ref: str) -> Snapshot:
    """Start a fresh snapshot stamped with the current UTC instant."""
    return Snapshot(captured_utc=datetime.now(tz=UTC).isoformat(), tenant_ref=tenant_ref)


def _label_dir(root: str | Path, label: str) -> Path:
    return Path(root) / label


def save(snapshot: Snapshot, root: str | Path = "snapshots", label: str = "default") -> Path:
    """Write a snapshot to root/label/<timestamp>.json and return the path.

    The filename is the capture instant formatted so files sort chronologically
    by name, which is what makes `latest` / `previous` resolution trivial.
    """
    directory = _label_dir(root, label)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.fromisoformat(snapshot.captured_utc).astimezone(UTC).strftime(_TIMESTAMP_FMT)
    path = directory / f"{stamp}.json"
    path.write_text(
        json.dumps(snapshot.to_dict(), indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )
    return path


def load(path: str | Path) -> Snapshot:
    """Read a snapshot JSON file back into a Snapshot."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return Snapshot.from_dict(data)


def list_snapshots(root: str | Path = "snapshots", label: str = "default") -> list[Path]:
    """All snapshot files for a label, oldest first (chronological by name)."""
    directory = _label_dir(root, label)
    if not directory.is_dir():
        return []
    return sorted(directory.glob("*.json"))


def resolve(ref: str, root: str | Path = "snapshots", label: str = "default") -> Path:
    """Turn a reference into a snapshot path.

    `ref` may be "latest", "previous", or an explicit path to a .json file.
    Raises FileNotFoundError (naming what was looked for) if it can't resolve -
    a missing snapshot must fail loudly, never resolve to nothing.
    """
    if ref not in ("latest", "previous"):
        path = Path(ref)
        if not path.is_file():
            raise FileNotFoundError(f"Snapshot not found: {ref}")
        return path

    snaps = list_snapshots(root, label)
    if ref == "latest":
        if not snaps:
            raise FileNotFoundError(f"No snapshots under {_label_dir(root, label)} to resolve 'latest'")
        return snaps[-1]
    # previous
    if len(snaps) < 2:
        raise FileNotFoundError(
            f"Need at least two snapshots under {_label_dir(root, label)} to resolve 'previous'"
        )
    return snaps[-2]
