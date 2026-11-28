"""CONN-TUNNEL-MANAGER-INVENTORY-R008.1: the SSH host rolls up to the machine class and observes its keys."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from scion_sdk.ingest import KnowledgeIngest

from tunnel_manager import connector_sources
from tunnel_manager.kg_ingest import ingest_hosts


class _Transport:
    def __init__(self) -> None:
        self.requests: list[Any] = []

    async def source_status(self, connector, stream):  # noqa: V107
        return SimpleNamespace(connector=connector, stream=stream, accepted_checkpoint=None)

    async def submit(self, request):
        self.requests.append(request)
        return SimpleNamespace(
            affected_count=len(request.records), relationship_count=len(request.relationships)
        )

    async def store_blob(self, data: bytes) -> str:
        raise AssertionError("no media")


def _observes(request: Any) -> list[Any]:
    return [r for r in request.relationships if r.relation_reference.endswith("/observes")]


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.1")
async def test_host_rolls_up_to_machine_and_ingest_emits_observes_links() -> None:
    mappings = connector_sources.SCHEMA_MAPPINGS
    assert mappings["Host"]["ontology_class"] == "Machine"
    assert mappings["HostGroup"]["ontology_class"] == "ResourceGroup"
    host = next(r for r in connector_sources.RESOURCES if r["name"] == "Host")
    assert [relation["name"] for relation in host["relations"]] == ["observes"]
    assert host["relations"][0]["target"] == "MachineKey"

    transport = _Transport()
    await ingest_hosts(
        {
            "lab": {"hostname": "lab.example.com", "user": "ops"},
            "same": {"hostname": "same"},
        },
        ingest=KnowledgeIngest(transport, loop=None),
    )
    (request,) = transport.requests
    links = _observes(request)
    by_source: dict[str, list[str]] = {}
    for link in links:
        by_source.setdefault(link.source.record_id, []).append(link.target.record_id)
    assert len(by_source["tunnel:host:lab"]) == 2  # the alias and the distinct hostname
    assert len(by_source["tunnel:host:same"]) == 1  # a hostname equal to the alias adds no link
    assert all(t.startswith("urn:machine-key:host:") for ts in by_source.values() for t in ts)
    assert links[0].relation_reference == "connector:tunnel-manager-mcp#relations/Host/observes"


@pytest.mark.spec("CONN-TUNNEL-MANAGER-INVENTORY-R008.1")
async def test_a_refused_key_skips_the_link_and_keeps_the_record() -> None:
    transport = _Transport()
    await ingest_hosts(
        {"unknown": {"hostname": "real.example.com"}},
        ingest=KnowledgeIngest(transport, loop=None),
    )
    (request,) = transport.requests
    assert [r.record_id for r in request.records] == ["tunnel:host:unknown"]
    links = _observes(request)
    assert len(links) == 1  # the placeholder alias is skipped; the real hostname still links
