"""Machine roll-up proofs for the SSH host class (row R008.1).

The SSH host rolls up to ``core:Machine``: the connector mapping declares
the roll-up, the Host resource lists the ``observes`` relation, and
``ingest_hosts`` links every host record to its machine key anchors. The
engine anchor is the one boundary faked here (``medulla.engine`` owns the
anchor derivation); every other layer — the SDK helper, the mapping, the
ingest — runs real.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest
from scion_sdk.ingest import AcceptedContract, KnowledgeIngest
from scion_sdk.machine import OBSERVES_RELATION, MachineKeyRefused

from tunnel_manager.connector_sources import RESOURCES, SCHEMA_MAPPINGS
from tunnel_manager.kg_ingest import CONTRACT, ingest_hosts

pytestmark = pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.1")


class _FakeTransport:
    def __init__(self) -> None:
        self.requests: list[Any] = []

    async def accepted_contract(self, _connector: str) -> AcceptedContract:
        return AcceptedContract(CONTRACT.digest)

    async def source_status(self, connector: str, stream: str):  # noqa: V107
        return SimpleNamespace(
            connector=connector, stream=stream, accepted_checkpoint=None
        )

    async def submit(self, request):
        self.requests.append(request)
        return SimpleNamespace(
            affected_count=len(request.records),
            relationship_count=len(request.relationships),
        )

    async def store_blob(self, data: bytes) -> str:
        raise AssertionError("this connector's node/edge ingestion carries no media")


@pytest.fixture
def ingest():
    transport = _FakeTransport()
    return KnowledgeIngest(transport, loop=None), transport


def _relationships(request):
    return [
        (
            record.source.record_id,
            record.target.record_id,
            record.relation_reference,
        )
        for record in request.relationships
    ]


def _entities(request):
    return {record.record_id: record for record in request.records}


def _anchor(kind: str, raw: str) -> str:
    """The documented engine anchor shape: kind, LF, value, first 32 hex."""
    digest = hashlib.sha256(f"{kind}\n{raw}".encode()).hexdigest()
    return f"urn:machine-key:{kind}:{digest[:32]}"


HOSTS = {
    "web-a": {"hostname": "web-a.example.invalid", "user": "ops", "port": 22},
    "web-b": {"hostname": "web-b", "user": "ops", "port": 22},
}


async def test_host_rolls_up_to_machine_and_ingest_emits_observes_links(
    ingest, monkeypatch
):
    """The class rolls up and every host links its machine key anchors."""
    service, transport = ingest
    monkeypatch.setattr(
        "scion_sdk.machine.machine_key_anchor", lambda kind, raw: _anchor(kind, raw)
    )

    # The declared roll-up: the mapping class and the resource relation.
    assert SCHEMA_MAPPINGS["Host"]["ontology_class"] == "Machine"
    assert SCHEMA_MAPPINGS["HostGroup"]["ontology_class"] == "ResourceGroup"
    host_resource = next(r for r in RESOURCES if r["name"] == "Host")
    assert host_resource["relations"] == [OBSERVES_RELATION]

    res = await ingest_hosts(HOSTS, ingest=service)
    assert res == {"nodes": 2, "edges": 3}
    request = transport.requests[0]

    # The records themselves are unchanged :Host nodes.
    entities = _entities(request)
    assert set(entities) == {"tunnel:host:web-a", "tunnel:host:web-b"}
    assert entities["tunnel:host:web-a"].payload["name"] == "web-a"

    observes = "#relations/Host/observes"
    links = {(source, target) for source, target, reference in _relationships(request)}
    assert all(
        reference.endswith(observes) for _s, _t, reference in _relationships(request)
    )
    assert links == {
        ("tunnel:host:web-a", _anchor("host", "web-a")),
        ("tunnel:host:web-a", _anchor("host", "web-a.example.invalid")),
        # A hostname equal to the alias adds no second link.
        ("tunnel:host:web-b", _anchor("host", "web-b")),
    }


async def test_a_refused_key_skips_the_link_and_keeps_the_record(ingest, monkeypatch):
    """A refused machine key skips its link; the record is still written."""

    def _refuse(kind: str, raw: str) -> str:
        raise MachineKeyRefused(kind, "malformed")

    service, transport = ingest
    monkeypatch.setattr("scion_sdk.machine.machine_key_anchor", _refuse)

    res = await ingest_hosts(HOSTS, ingest=service)
    assert res == {"nodes": 2, "edges": 0}
    request = transport.requests[0]
    assert set(_entities(request)) == {"tunnel:host:web-a", "tunnel:host:web-b"}
    assert _relationships(request) == []
