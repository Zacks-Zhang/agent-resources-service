"""北向 Memory API：真实 FastAPI + 真实服务 + 真实 PostgreSQL + 真实 Ed25519 assertion。"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import asdict, fields
from datetime import timedelta
from http import HTTPStatus
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient
from memory.manual.support import (
    CALLER_A,
    CALLER_B,
    HMAC_KEY,
    IDP,
    NOW,
    ActorSpec,
    ApiHarness,
    FakeExternalCleanupPort,
    ItemSeed,
    LoopRunner,
    MemoryPostgres,
    api_headers,
    api_token,
    build_api_harness,
    caller_only_principal,
    make_identity,
    seed_items,
    seed_revisions,
)

from ars.contracts.schema import validate_contract
from ars.domains.mcp.api.auth import SCOPE_HEADER, CallerScopeAuthenticator
from ars.domains.memory.api import router
from ars.domains.memory.api.auth import (
    MEMORY_SCOPE,
)
from ars.domains.memory.api.responses import CapabilitiesOut
from ars.domains.memory.domain.capabilities import BUILTIN_CAPABILITIES
from ars.domains.memory.domain.errors import InvalidRequest, ItemNotFound
from ars.domains.memory.providers.builtin import (
    CAPABILITIES as BUILTIN_PROVIDER_CAPABILITIES,
)
from ars.domains.memory.providers.builtin import BuiltinMemoryProvider
from ars.domains.memory.providers.spi import ProviderCapabilities

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = ROOT / "contracts"
BASE = "/api/v1/callers/caller-a"
OTHER_BASE = "/api/v1/callers/caller-b"
REVISION_2 = 2
EXPORTED_ITEMS = 2
SPACE = "space-1"
ABSENT = "00000000-0000-0000-0000-000000000000"
PROBLEM_KEYS = {"type", "title", "status", "detail", "code", "request_id", "retryable"}
UNRELATED_SCOPE = ("mcp:caller",)
EXPECTED_CAPABILITIES = {
    "provider_id": "builtin-memory",
    "protocol_version": "1.0.0",
    "supports_vector_search": False,
    "supports_extraction": False,
    "supports_external_forget": False,
    "max_top_k": 100,
}
MAX_TOP_K_BOUND = 1000
BIGINT_MAX = 9223372036854775807
BIGINT_MAX_PLUS_ONE = 9223372036854775808
REVISION_KEYS = {"item_id", "revisions", "next_after_revision"}
PAGED_HISTORY = 205
FIRST_PAGE_END = 100
SECOND_PAGE_END = 200
SMALL_PAGE_SIZE = 2
SMALL_NEXT_AFTER_REVISION = 4


def _load(name: str) -> dict[str, Any]:
    return json.loads((CONTRACTS / name).read_text(encoding="utf-8"))


def _problem(response: Any) -> dict[str, Any]:
    body = response.json()
    validate_contract(body, _load("common/problem-details.schema.json"))
    assert response.headers["content-type"].startswith("application/problem+json")
    assert set(body) >= PROBLEM_KEYS
    return body


def _task(response: Any) -> dict[str, Any]:
    body = response.json()
    validate_contract(body, _load("common/task.schema.json"))
    assert body["domain"] == "memory"
    return body


@pytest.fixture
def runner(clean_memory: None) -> Iterator[LoopRunner]:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


@pytest.fixture
def api(
    clean_memory: None, memory_postgres: MemoryPostgres, monkeypatch: pytest.MonkeyPatch
) -> Iterator[ApiHarness]:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", HMAC_KEY.decode())
    harness = build_api_harness(memory_postgres)
    with harness.client:
        yield harness


def _create_space(client: TestClient, *, space_id: str = SPACE, key: str = "space-1") -> Any:
    return client.post(
        f"{BASE}/memory-spaces",
        headers=api_headers(idempotency_key=key),
        json={"space_id": space_id, "retention_days": None},
    )


def _append_episode(client: TestClient, *, key: str = "episode-1") -> dict[str, Any]:
    response = client.post(
        f"{BASE}/memory-spaces/{SPACE}/episodes",
        headers=api_headers(idempotency_key=key),
        json={
            "actor": {"kind": "user", "ref": "user-1"},
            "occurred_at": "2026-11-25T12:00:00Z",
            "source_ref": "chat://room/1#m1",
            "sensitivity": "normal",
            "content": "用户偏好每周一早上汇总待办。",
        },
    )
    assert response.status_code == HTTPStatus.CREATED, response.text
    return response.json()


def _create_item(
    client: TestClient,
    *,
    key: str = "item-1",
    content: str = "偏好中文回复",
    episode_id: str | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    provenance = (
        [{"source_kind": "episode", "source_ref": "chat://room/1#m1", "episode_id": episode_id}]
        if episode_id
        else []
    )
    return client.post(
        f"{BASE}/memory-items",
        headers=headers or api_headers(idempotency_key=key),
        json={
            "space_id": SPACE,
            "kind": "semantic",
            "content": content,
            "valid_from": "2026-12-05T12:00:00Z",
            "valid_until": None,
            "importance": 10,
            "provenance": provenance,
        },
    )


def _create_http_item(
    api: ApiHarness, *, key: str = "item-1", content: str = "偏好中文回复"
) -> str:
    assert _create_space(api.client).status_code == HTTPStatus.CREATED
    created = _create_item(api.client, key=key, content=content)
    assert created.status_code == HTTPStatus.CREATED, created.text
    return str(created.json()["item_id"])


def _revision_page(
    api: ApiHarness, item_path: str, params: dict[str, Any] | None = None
) -> dict[str, Any]:
    response = api.client.get(item_path, headers=api_headers(), params=params)
    assert response.status_code == HTTPStatus.OK, response.text
    page = response.json()
    assert set(page) == REVISION_KEYS
    return page


def _search(client: TestClient, body: dict[str, Any], headers: dict[str, str] | None = None) -> Any:
    query = {
        "space_id": SPACE,
        "as_of": None,
        "valid_only": False,
        "top_k": 10,
        "query": None,
        "kind": None,
        "user": None,
        "agent": None,
        "session": None,
        **body,
    }
    return client.post(f"{BASE}/memory-search:query", headers=headers or api_headers(), json=query)


def test_missing_or_invalid_token_is_401_problem(api: ApiHarness) -> None:
    missing = api.client.get(f"{BASE}/memory-spaces/{SPACE}")
    assert missing.status_code == HTTPStatus.UNAUTHORIZED
    assert _problem(missing)["code"] == "authentication_required"
    tampered = api.client.get(
        f"{BASE}/memory-spaces/{SPACE}",
        headers={SCOPE_HEADER: api_headers()[SCOPE_HEADER][:-4] + "AAAA"},
    )
    assert tampered.status_code == HTTPStatus.UNAUTHORIZED
    assert _problem(tampered)["code"] == "authentication_required"
    expired = api.client.get(
        f"{BASE}/memory-spaces/{SPACE}",
        headers={
            SCOPE_HEADER: api_token(scopes=(MEMORY_SCOPE,), expires_at=NOW - timedelta(seconds=1))
        },
    )
    assert expired.status_code == HTTPStatus.UNAUTHORIZED


def test_token_without_memory_scope_is_403(api: ApiHarness) -> None:
    response = api.client.get(
        f"{BASE}/memory-spaces/{SPACE}", headers=api_headers(scopes=UNRELATED_SCOPE)
    )
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert _problem(response)["code"] == "permission_denied"


def test_admin_scope_is_required_for_management_endpoints(api: ApiHarness) -> None:
    caller = api_headers(scopes=(MEMORY_SCOPE,))
    for response in (
        api.client.post(
            f"{BASE}/memory-spaces",
            headers={**caller, "Idempotency-Key": "k"},
            json={"space_id": SPACE, "retention_days": None},
        ),
        api.client.post(
            f"{BASE}/memory-spaces/{SPACE}:forget",
            headers={**caller, "Idempotency-Key": "k"},
            json={"reason": "cleanup"},
        ),
        api.client.post(
            f"{BASE}/memory-spaces/{SPACE}:export",
            headers={**caller, "Idempotency-Key": "k"},
            json={"max_items": 10},
        ),
        api.client.get(f"{BASE}/memory-items/{ABSENT}/revisions", headers=caller),
        api.client.post(
            f"{BASE}/memory-items/{ABSENT}/revisions/1:resolve",
            headers={**caller, "Idempotency-Key": "k"},
            json={"resolution": "accepted", "expected_current_revision": 1, "reason": "x"},
        ),
    ):
        assert response.status_code == HTTPStatus.FORBIDDEN, response.text
        assert _problem(response)["code"] == "permission_denied"


def test_caller_path_mismatch_is_404(api: ApiHarness) -> None:
    response = api.client.get(
        "/api/v1/callers/caller-b/memory-spaces/space-1", headers=api_headers()
    )
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert _problem(response)["code"] == "caller_scope_mismatch"


def test_memory_capabilities_returns_exact_frozen_six_field_contract(api: ApiHarness) -> None:
    response = api.client.get(
        f"{BASE}/memory/capabilities", headers=api_headers(scopes=(MEMORY_SCOPE,))
    )
    assert response.status_code == HTTPStatus.OK, response.text
    assert response.headers["content-type"].startswith("application/json")
    body = response.json()
    assert body == EXPECTED_CAPABILITIES
    assert set(body) == set(EXPECTED_CAPABILITIES)
    assert type(body["max_top_k"]) is int
    assert type(body["supports_vector_search"]) is bool
    assert type(body["supports_extraction"]) is bool
    assert type(body["supports_external_forget"]) is bool


def test_memory_capabilities_requires_caller_scope_and_matching_caller_path(
    api: ApiHarness,
) -> None:
    missing = api.client.get(f"{BASE}/memory/capabilities")
    assert missing.status_code == HTTPStatus.UNAUTHORIZED
    assert _problem(missing)["code"] == "authentication_required"
    unrelated = api.client.get(
        f"{BASE}/memory/capabilities", headers=api_headers(scopes=UNRELATED_SCOPE)
    )
    assert unrelated.status_code == HTTPStatus.FORBIDDEN
    assert _problem(unrelated)["code"] == "permission_denied"
    mismatch = api.client.get(f"{OTHER_BASE}/memory/capabilities", headers=api_headers())
    assert mismatch.status_code == HTTPStatus.NOT_FOUND
    assert _problem(mismatch)["code"] == "caller_scope_mismatch"


def test_memory_capabilities_matches_builtin_spi_without_provider_drift(api: ApiHarness) -> None:
    response = api.client.get(f"{BASE}/memory/capabilities", headers=api_headers())
    assert response.status_code == HTTPStatus.OK, response.text
    spi = BuiltinMemoryProvider(api.services).capabilities()
    body = response.json()
    assert body == asdict(spi)
    assert [item.name for item in fields(ProviderCapabilities)] == [
        "provider_id",
        "protocol_version",
        "supports_vector_search",
        "supports_extraction",
        "supports_external_forget",
        "max_top_k",
    ]
    assert spi is api.services.capabilities
    assert spi is BUILTIN_PROVIDER_CAPABILITIES
    assert set(CapabilitiesOut.model_fields) == {item.name for item in fields(ProviderCapabilities)}
    assert spi is BUILTIN_CAPABILITIES


def test_cross_caller_reads_are_indistinguishable_from_absent(api: ApiHarness) -> None:
    assert _create_space(api.client).status_code == HTTPStatus.CREATED
    episode = _append_episode(api.client)
    item = _create_item(api.client, episode_id=episode["episode_id"])
    assert item.status_code == HTTPStatus.CREATED
    accepted = api.client.post(
        f"{BASE}/memory-spaces/{SPACE}:export",
        headers=api_headers(idempotency_key="export-1"),
        json={"max_items": 10},
    )
    task_id = accepted.json()["task_id"]
    other = api_headers(caller_id="caller-b")
    for present, absent in (
        (f"{OTHER_BASE}/memory-spaces/{SPACE}", f"{OTHER_BASE}/memory-spaces/absent"),
        (
            f"{OTHER_BASE}/memory-spaces/{SPACE}/episodes/{episode['episode_id']}",
            f"{OTHER_BASE}/memory-spaces/{SPACE}/episodes/{ABSENT}",
        ),
        (
            f"{OTHER_BASE}/memory-items/{item.json()['item_id']}",
            f"{OTHER_BASE}/memory-items/{ABSENT}",
        ),
        (
            f"/api/v1/callers/caller-b/memory/tasks/{task_id}",
            f"/api/v1/callers/caller-b/memory/tasks/{ABSENT}",
        ),
        (
            f"/api/v1/callers/caller-b/memory/tasks/{task_id}/export",
            f"/api/v1/callers/caller-b/memory/tasks/{ABSENT}/export",
        ),
    ):
        present_response = api.client.get(present, headers=other)
        absent_response = api.client.get(absent, headers=other)
        assert present_response.status_code == absent_response.status_code, present
        present_body, absent_body = _problem(present_response), _problem(absent_response)
        assert present_body["code"] == absent_body["code"]
        assert present_body["status"] >= HTTPStatus.NOT_FOUND
        assert present_body["code"] in {
            "space_not_found",
            "episode_not_found",
            "item_not_found",
            "task_not_found",
        }


def test_idempotency_key_is_required(api: ApiHarness) -> None:
    bodies = {
        "post": (
            f"{BASE}/memory-spaces",
            {"space_id": SPACE, "retention_days": None},
        ),
        "episode": (
            f"{BASE}/memory-spaces/{SPACE}/episodes",
            {
                "actor": {"kind": "user", "ref": "user-1"},
                "occurred_at": "2026-11-25T12:00:00Z",
                "source_ref": "chat://room/1#m1",
                "sensitivity": "normal",
                "content": "正文",
            },
        ),
        "item": (
            f"{BASE}/memory-items",
            {
                "space_id": SPACE,
                "kind": "semantic",
                "content": "正文",
                "valid_from": "2026-12-05T12:00:00Z",
                "valid_until": None,
                "importance": 1,
                "provenance": [],
            },
        ),
        "forget": (f"{BASE}/memory-spaces/{SPACE}:forget", {"reason": "cleanup"}),
        "export": (f"{BASE}/memory-spaces/{SPACE}:export", {"max_items": 10}),
    }
    for path, body in bodies.values():
        response = api.client.post(path, headers=api_headers(), json=body)
        assert response.status_code == HTTPStatus.BAD_REQUEST, path
        assert _problem(response)["code"] == "idempotency_key_required"
    for method, path, body in (
        (
            "patch",
            f"{BASE}/memory-items/{ABSENT}",
            {"expected_revision": 1, "reason": "r", "content": "c"},
        ),
        ("delete", f"{BASE}/memory-items/{ABSENT}", {"reason": "r"}),
        (
            "post",
            f"{BASE}/memory-items/{ABSENT}/revisions/1:resolve",
            {"resolution": "accepted", "expected_current_revision": 1, "reason": "r"},
        ),
    ):
        response = api.client.request(method.upper(), path, headers=api_headers(), json=body)
        assert response.status_code == HTTPStatus.BAD_REQUEST, path
        assert _problem(response)["code"] == "idempotency_key_required"


def test_idempotent_replay_and_conflict_over_http(api: ApiHarness) -> None:
    first = _create_space(api.client)
    assert first.status_code == HTTPStatus.CREATED
    replay = _create_space(api.client)
    assert replay.status_code == HTTPStatus.CREATED
    assert replay.json() == first.json()
    conflict = api.client.post(
        f"{BASE}/memory-spaces",
        headers=api_headers(idempotency_key="space-1"),
        json={"space_id": SPACE, "retention_days": 30},
    )
    assert conflict.status_code == HTTPStatus.CONFLICT
    body = _problem(conflict)
    assert body["code"] == "idempotency_key_conflict"
    duplicate = api.client.post(
        f"{BASE}/memory-spaces",
        headers=api_headers(idempotency_key="space-2"),
        json={"space_id": SPACE, "retention_days": None},
    )
    assert duplicate.status_code == HTTPStatus.CONFLICT
    assert _problem(duplicate)["code"] == "space_already_exists"


def test_item_lifecycle_over_http(api: ApiHarness) -> None:
    assert _create_space(api.client).status_code == HTTPStatus.CREATED
    episode = _append_episode(api.client)
    created = _create_item(api.client, episode_id=episode["episode_id"])
    assert created.status_code == HTTPStatus.CREATED, created.text
    item = created.json()
    assert set(item) == {
        "item_id",
        "space_id",
        "kind",
        "content",
        "scope",
        "valid_from",
        "valid_until",
        "importance",
        "status",
        "revision",
        "observed_at",
        "created_at",
        "updated_at",
        "tombstoned_at",
        "provenance",
    }
    assert item["scope"] == {"user": None, "agent": None, "session": None}
    assert item["provenance"][0]["episode_id"] == episode["episode_id"]
    item_path = f"{BASE}/memory-items/{item['item_id']}"
    fetched = api.client.get(item_path, headers=api_headers())
    assert fetched.status_code == HTTPStatus.OK
    assert fetched.json() == item
    patched = api.client.patch(
        item_path,
        headers=api_headers(idempotency_key="patch-1"),
        json={"expected_revision": 1, "reason": "manual", "content": "偏好英文回复"},
    )
    assert patched.status_code == HTTPStatus.OK, patched.text
    assert patched.json()["revision"] == REVISION_2
    stale = api.client.patch(
        item_path,
        headers=api_headers(idempotency_key="patch-2"),
        json={"expected_revision": 1, "reason": "late", "content": "迟到修改"},
    )
    assert stale.status_code == HTTPStatus.CONFLICT
    body = _problem(stale)
    assert body["code"] == "revision_conflict"
    assert body["status"] == HTTPStatus.CONFLICT
    revisions = api.client.get(f"{item_path}/revisions", headers=api_headers())
    assert revisions.status_code == HTTPStatus.OK
    assert [revision["state"] for revision in revisions.json()["revisions"]] == [
        "superseded",
        "current",
        "competing",
    ]
    resolved = api.client.post(
        f"{item_path}/revisions/3:resolve",
        headers=api_headers(idempotency_key="resolve-1"),
        json={"resolution": "rejected", "expected_current_revision": 2, "reason": "reject"},
    )
    assert resolved.status_code == HTTPStatus.OK
    assert resolved.json()["content"] == "偏好英文回复"
    deleted = api.client.request(
        "DELETE",
        item_path,
        headers=api_headers(idempotency_key="delete-1"),
        json={"reason": "gone"},
    )
    assert deleted.status_code == HTTPStatus.OK
    assert deleted.json()["status"] == "forgotten"
    again = api.client.request(
        "DELETE",
        item_path,
        headers=api_headers(idempotency_key="delete-2"),
        json={"reason": "again"},
    )
    assert again.status_code == HTTPStatus.OK
    assert again.json() == deleted.json()
    gone = api.client.get(item_path, headers=api_headers())
    assert gone.status_code == HTTPStatus.NOT_FOUND
    assert _problem(gone)["code"] == "item_not_found"


def test_revisions_page_uses_revision_keyset_and_returns_at_most_100(
    api: ApiHarness, runner: LoopRunner, memory_postgres: MemoryPostgres
) -> None:
    item_id = _create_http_item(api)
    item_path = f"{BASE}/memory-items/{item_id}/revisions"
    runner.run(seed_revisions(memory_postgres, CALLER_A, SPACE, UUID(item_id), total=PAGED_HISTORY))
    first_body = _revision_page(api, item_path)
    assert first_body["item_id"] == item_id
    assert [revision["revision"] for revision in first_body["revisions"]] == list(range(1, 101))
    assert first_body["next_after_revision"] == FIRST_PAGE_END
    second_body = _revision_page(api, item_path, {"after_revision": FIRST_PAGE_END})
    assert second_body["item_id"] == item_id
    assert [revision["revision"] for revision in second_body["revisions"]] == list(range(101, 201))
    assert second_body["next_after_revision"] == SECOND_PAGE_END
    third_body = _revision_page(api, item_path, {"after_revision": SECOND_PAGE_END})
    assert third_body["item_id"] == item_id
    assert [revision["revision"] for revision in third_body["revisions"]] == list(range(201, 206))
    assert third_body["next_after_revision"] is None
    pages = [first_body, second_body, third_body]
    assert [len(page["revisions"]) for page in pages] == [100, 100, 5]
    assert [revision["revision"] for page in pages for revision in page["revisions"]] == list(
        range(1, PAGED_HISTORY + 1)
    )
    assert [page["next_after_revision"] for page in pages] == [100, 200, None]
    exact = _create_item(api.client, key="item-2", content="恰好一百条")
    assert exact.status_code == HTTPStatus.CREATED, exact.text
    exact_id = str(exact.json()["item_id"])
    runner.run(seed_revisions(memory_postgres, CALLER_A, SPACE, UUID(exact_id), total=100))
    exact_body = _revision_page(api, f"{BASE}/memory-items/{exact_id}/revisions")
    assert [revision["revision"] for revision in exact_body["revisions"]] == list(range(1, 101))
    assert exact_body["next_after_revision"] is None
    small_body = _revision_page(api, item_path, {"page_size": SMALL_PAGE_SIZE})
    assert [revision["revision"] for revision in small_body["revisions"]] == [1, 2]
    assert small_body["next_after_revision"] == SMALL_PAGE_SIZE
    small_next_body = _revision_page(
        api, item_path, {"after_revision": SMALL_PAGE_SIZE, "page_size": SMALL_PAGE_SIZE}
    )
    assert [revision["revision"] for revision in small_next_body["revisions"]] == [3, 4]
    assert small_next_body["next_after_revision"] == SMALL_NEXT_AFTER_REVISION
    principal = runner.run(caller_only_principal())
    service_page = runner.run(
        api.services.items.revisions(principal, UUID(item_id), page_size=SMALL_PAGE_SIZE)
    )
    assert [revision["revision"] for revision in service_page["revisions"]] == [1, 2]
    assert service_page["next_after_revision"] == SMALL_PAGE_SIZE
    service_exact = runner.run(api.services.items.revisions(principal, UUID(exact_id)))
    service_revisions = [revision["revision"] for revision in service_exact["revisions"]]
    assert service_revisions == list(range(1, 101))
    assert service_exact["next_after_revision"] is None


def test_revisions_page_rejects_page_size_0_101_non_integer_and_negative_after_revision(
    api: ApiHarness, runner: LoopRunner
) -> None:
    item_id = _create_http_item(api, content="敏感正文-sentinel")
    item_path = f"{BASE}/memory-items/{item_id}/revisions"
    invalid = (
        ({"page_size": 0}, "query.page_size"),
        ({"page_size": 101}, "query.page_size"),
        ({"page_size": "abc"}, "query.page_size"),
        ({"after_revision": -1}, "query.after_revision"),
        ({"after_revision": "abc"}, "query.after_revision"),
        ({"after_revision": BIGINT_MAX_PLUS_ONE}, "query.after_revision"),
    )
    for query, field in invalid:
        response = api.client.get(item_path, headers=api_headers(), params=query)
        assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY, (query, response.text)
        body = _problem(response)
        assert body["code"] == "invalid_request"
        _assert_details_match_contracts(body)
        assert [detail.get("field") for detail in body["details"]] == [field]
        assert "敏感正文-sentinel" not in response.text
    principal = runner.run(caller_only_principal())
    provider = BuiltinMemoryProvider(api.services)
    with pytest.raises(InvalidRequest):
        runner.run(api.services.items.revisions(principal, UUID(item_id), page_size=101))
    with pytest.raises(InvalidRequest):
        runner.run(api.services.items.revisions(principal, UUID(item_id), after_revision=-1))
    with pytest.raises(InvalidRequest):
        runner.run(api.services.items.revisions(principal, UUID(item_id), page_size=True))
    with pytest.raises(InvalidRequest):
        runner.run(provider.listRevisions(principal, UUID(item_id), page_size=True))
    with pytest.raises(InvalidRequest):
        runner.run(
            provider.listRevisions(principal, UUID(item_id), after_revision=BIGINT_MAX_PLUS_ONE)
        )


def test_revisions_after_end_returns_empty_page_for_existing_item_but_missing_item_is_404(
    api: ApiHarness, runner: LoopRunner, memory_postgres: MemoryPostgres
) -> None:
    item_id = _create_http_item(api)
    patched = api.client.patch(
        f"{BASE}/memory-items/{item_id}",
        headers=api_headers(idempotency_key="patch-1"),
        json={"expected_revision": 1, "reason": "manual", "content": "偏好英文回复"},
    )
    assert patched.status_code == HTTPStatus.OK, patched.text
    item_path = f"{BASE}/memory-items/{item_id}/revisions"
    empty = {"item_id": item_id, "revisions": [], "next_after_revision": None}
    assert _revision_page(api, item_path, {"after_revision": 2}) == empty
    assert _revision_page(api, item_path, {"after_revision": BIGINT_MAX}) == empty
    raw = api.client.get(f"{BASE}/memory-items/{uuid4()}/revisions", headers=api_headers())
    assert raw.status_code == HTTPStatus.NOT_FOUND
    assert _problem(raw)["code"] == "item_not_found"
    cross = api.client.get(
        f"{OTHER_BASE}/memory-items/{item_id}/revisions",
        headers=api_headers(caller_id=CALLER_B.caller_id),
    )
    assert cross.status_code == HTTPStatus.NOT_FOUND
    assert _problem(cross)["code"] == "item_not_found"
    (seeded_id,) = runner.run(
        seed_items(memory_postgres, CALLER_A, [ItemSeed(SPACE, "只有 item 行", 1)])
    )
    no_log = api.client.get(f"{BASE}/memory-items/{seeded_id}/revisions", headers=api_headers())
    assert no_log.status_code == HTTPStatus.NOT_FOUND
    assert _problem(no_log)["code"] == "item_not_found"
    principal = runner.run(caller_only_principal())
    assert (
        runner.run(api.services.items.revisions(principal, UUID(item_id), after_revision=2))
        == empty
    )
    assert (
        runner.run(
            api.services.items.revisions(principal, UUID(item_id), after_revision=BIGINT_MAX)
        )
        == empty
    )
    with pytest.raises(ItemNotFound):
        runner.run(api.services.items.revisions(principal, UUID(str(seeded_id))))


def test_admin_audit_still_reads_forgotten_item_revisions_within_caller(
    api: ApiHarness,
) -> None:
    item_id = _create_http_item(api)
    item_path = f"{BASE}/memory-items/{item_id}"
    deleted = api.client.request(
        "DELETE",
        item_path,
        headers=api_headers(idempotency_key="delete-1"),
        json={"reason": "gone"},
    )
    assert deleted.status_code == HTTPStatus.OK, deleted.text
    response = api.client.get(f"{item_path}/revisions", headers=api_headers())
    assert response.status_code == HTTPStatus.OK, response.text
    body = response.json()
    assert set(body) == REVISION_KEYS
    assert body["item_id"] == item_id
    assert body["next_after_revision"] is None
    assert [
        (revision["revision"], revision["change_type"], revision["state"])
        for revision in body["revisions"]
    ] == [(1, "create", "superseded"), (2, "forget", "current")]
    first_page = api.client.get(
        f"{item_path}/revisions", headers=api_headers(), params={"page_size": 1}
    )
    assert first_page.status_code == HTTPStatus.OK, first_page.text
    first_body = first_page.json()
    assert [revision["revision"] for revision in first_body["revisions"]] == [1]
    assert first_body["next_after_revision"] == 1
    second_page = api.client.get(
        f"{item_path}/revisions",
        headers=api_headers(),
        params={"after_revision": 1, "page_size": 1},
    )
    assert second_page.status_code == HTTPStatus.OK, second_page.text
    second_body = second_page.json()
    assert [revision["revision"] for revision in second_body["revisions"]] == [2]
    assert second_body["next_after_revision"] is None
    after_end = api.client.get(
        f"{item_path}/revisions", headers=api_headers(), params={"after_revision": 2}
    )
    assert after_end.status_code == HTTPStatus.OK, after_end.text
    assert after_end.json() == {"item_id": item_id, "revisions": [], "next_after_revision": None}
    cross = api.client.get(
        f"{OTHER_BASE}/memory-items/{item_id}/revisions",
        headers=api_headers(caller_id=CALLER_B.caller_id),
    )
    assert cross.status_code == HTTPStatus.NOT_FOUND
    assert _problem(cross)["code"] == "item_not_found"


def test_validation_errors_are_422_without_input(api: ApiHarness) -> None:
    naive = api.client.post(
        f"{BASE}/memory-spaces/{SPACE}/episodes",
        headers=api_headers(idempotency_key="e"),
        json={
            "actor": {"kind": "user", "ref": "user-1"},
            "occurred_at": "2026-11-25T12:00:00",
            "source_ref": "chat://room/1#m1",
            "sensitivity": "normal",
            "content": "secret-sentinel-body",
        },
    )
    assert naive.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    body = _problem(naive)
    assert body["code"] == "invalid_request"
    assert body["details"]
    assert "secret-sentinel-body" not in json.dumps(body)
    extra = api.client.post(
        f"{BASE}/memory-spaces",
        headers=api_headers(idempotency_key="k"),
        json={"space_id": SPACE, "retention_days": None, "scope": {"user": {}}},
    )
    assert extra.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    no_change = api.client.patch(
        f"{BASE}/memory-items/{ABSENT}",
        headers=api_headers(idempotency_key="k"),
        json={"expected_revision": 1, "reason": "nothing"},
    )
    assert no_change.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    inconsistent = _search(api.client, {"valid_only": True, "as_of": None})
    assert inconsistent.status_code == HTTPStatus.UNPROCESSABLE_ENTITY


def test_search_with_real_actor_assertion_narrows_scope(api: ApiHarness) -> None:
    assertion = api.identity.assertion
    actor_headers = api_headers(assertion=assertion)
    assert (
        api.client.post(
            f"{BASE}/memory-spaces",
            headers={**actor_headers, "Idempotency-Key": "space-1"},
            json={"space_id": SPACE, "retention_days": None},
        ).status_code
        == HTTPStatus.CREATED
    )
    actor_item = _create_item(
        api.client,
        content="needle actor memory",
        headers={**actor_headers, "Idempotency-Key": "item-1"},
    )
    assert actor_item.status_code == HTTPStatus.CREATED, actor_item.text
    caller_only = _create_item(api.client, key="item-2", content="needle caller memory")
    assert caller_only.status_code == HTTPStatus.CREATED, caller_only.text
    request_id = "req-actor-1"
    narrowed = _search(
        api.client,
        {"query": "needle", "user": {"issuer": IDP, "subject": "user-a"}},
        headers={**actor_headers, "X-Request-Id": request_id},
    )
    assert narrowed.status_code == HTTPStatus.OK, narrowed.text
    assert [item["content"] for item in narrowed.json()["items"]] == ["needle actor memory"]
    widened = _search(
        api.client,
        {"query": "needle", "user": {"issuer": IDP, "subject": "user-b"}},
        headers=actor_headers,
    )
    assert widened.status_code == HTTPStatus.FORBIDDEN
    assert _problem(widened)["code"] == "scope_violation"
    unauthenticated_actor = _search(api.client, {"query": "needle"})
    assert [item["content"] for item in unauthenticated_actor.json()["items"]] == [
        "needle caller memory"
    ]
    other_session = api_headers(assertion=make_identity(ActorSpec(session_epoch="8")).assertion)
    rejected = _search(api.client, {"query": "needle"}, headers=other_session)
    assert rejected.status_code == HTTPStatus.UNAUTHORIZED
    assert _problem(rejected)["code"] == "authentication_required"


def test_forget_and_export_task_flow_over_http(api: ApiHarness, runner: LoopRunner) -> None:
    assert _create_space(api.client).status_code == HTTPStatus.CREATED
    assert _create_item(api.client).status_code == HTTPStatus.CREATED
    forgotten = api.client.post(
        f"{BASE}/memory-spaces/{SPACE}:forget",
        headers=api_headers(idempotency_key="forget-1"),
        json={"reason": "cleanup"},
    )
    assert forgotten.status_code == HTTPStatus.ACCEPTED, forgotten.text
    task = _task(forgotten)
    assert (
        forgotten.headers["location"] == f"/api/v1/callers/caller-a/memory/tasks/{task['task_id']}"
    )
    assert task["status"] == "queued"
    assert (
        task["extensions"]["com.omniagent.ars/memory"]["external_cleanup"]
        == "pending_reconciliation"
    )
    assert task["extensions"]["com.omniagent.ars/memory"]["compliance"] == "compliant"
    forgotten_space = api.client.get(f"{BASE}/memory-spaces/{SPACE}", headers=api_headers())
    assert forgotten_space.json()["status"] == "forgotten"
    assert _search(api.client, {}).json()["items"] == []
    runner.run(
        api.services.consolidation.run_once(CALLER_A, UUID(task["task_id"]), owner="api-test")
    )
    done = _task(
        api.client.get(
            f"/api/v1/callers/caller-a/memory/tasks/{task['task_id']}", headers=api_headers()
        )
    )
    assert done["status"] == "succeeded"
    assert done["result_ref"] == f"ars://memory/forget/{task['task_id']}"
    assert done["extensions"]["com.omniagent.ars/memory"]["external_cleanup"] == "not_required"
    export = api.client.post(
        f"{BASE}/memory-spaces/{SPACE}:export",
        headers=api_headers(idempotency_key="export-1"),
        json={"max_items": 10},
    )
    assert export.status_code == HTTPStatus.CONFLICT
    assert _problem(export)["code"] == "space_not_active"


def test_export_download_and_limits_over_http(api: ApiHarness, runner: LoopRunner) -> None:
    assert _create_space(api.client).status_code == HTTPStatus.CREATED
    episode = _append_episode(api.client)
    assert (
        _create_item(api.client, episode_id=episode["episode_id"]).status_code == HTTPStatus.CREATED
    )
    assert _create_item(api.client, key="item-2").status_code == HTTPStatus.CREATED
    export_path = f"{BASE}/memory-spaces/{SPACE}:export"
    accepted = api.client.post(
        export_path, headers=api_headers(idempotency_key="export-1"), json={"max_items": 10}
    )
    assert accepted.status_code == HTTPStatus.ACCEPTED
    task = _task(accepted)
    download = f"/api/v1/callers/caller-a/memory/tasks/{task['task_id']}/export"
    not_ready = api.client.get(download, headers=api_headers())
    assert not_ready.status_code == HTTPStatus.CONFLICT
    assert _problem(not_ready)["code"] == "export_not_ready"
    runner.run(
        api.services.consolidation.run_once(CALLER_A, UUID(task["task_id"]), owner="api-test")
    )
    document = api.client.get(download, headers=api_headers())
    assert document.status_code == HTTPStatus.OK, document.text
    assert document.json()["item_count"] == EXPORTED_ITEMS
    with_provenance = [entry for entry in document.json()["items"] if entry["item"]["provenance"]]
    assert len(with_provenance) == 1
    assert with_provenance[0]["item"]["provenance"][0]["source_kind"] == "episode"
    limited = api.client.post(
        export_path, headers=api_headers(idempotency_key="export-2"), json={"max_items": 1}
    )
    limited_task = _task(limited)
    runner.run(
        api.services.consolidation.run_once(
            CALLER_A, UUID(limited_task["task_id"]), owner="api-test"
        )
    )
    failed = _task(
        api.client.get(
            f"/api/v1/callers/caller-a/memory/tasks/{limited_task['task_id']}",
            headers=api_headers(),
        )
    )
    assert failed["status"] == "failed"
    assert failed["error"]["code"] == "export_limit_exceeded"
    assert "result_ref" not in failed
    assert (
        api.client.get(
            f"/api/v1/callers/caller-a/memory/tasks/{limited_task['task_id']}/export",
            headers=api_headers(),
        ).status_code
        == HTTPStatus.CONFLICT
    )


def test_failed_task_error_does_not_leak_exception_text(
    clean_memory: None, memory_postgres: MemoryPostgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", HMAC_KEY.decode())
    external = FakeExternalCleanupPort(outcomes=[RuntimeError("secret-provider-token")])
    harness = build_api_harness(memory_postgres, external=external)
    with harness.client:
        assert _create_space(harness.client).status_code == HTTPStatus.CREATED
        accepted = harness.client.post(
            f"{BASE}/memory-spaces/{SPACE}:forget",
            headers=api_headers(idempotency_key="forget-1"),
            json={"reason": "cleanup"},
        )
        task_id = accepted.json()["task_id"]
        loop_runner = LoopRunner()
        try:
            loop_runner.run(
                harness.services.consolidation.run_once(CALLER_A, UUID(task_id), owner="x")
            )
        finally:
            loop_runner.close()
        failed = _task(
            harness.client.get(
                f"/api/v1/callers/caller-a/memory/tasks/{task_id}", headers=api_headers()
            )
        )
        assert failed["status"] == "failed"
        assert failed["error"]["code"] == "forget_failed"
        assert "secret-provider-token" not in json.dumps(failed)


def test_actor_assertion_failures_fail_closed(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    identity = make_identity()
    unknown = make_identity(ActorSpec()).assertion
    configured = build_api_harness(memory_postgres, identity=identity)
    with configured.client:
        rejected = configured.client.get(
            f"{BASE}/memory-spaces/{SPACE}", headers=api_headers(assertion=unknown)
        )
        assert rejected.status_code == HTTPStatus.UNAUTHORIZED
        assert _problem(rejected)["code"] == "authentication_required"
        fact_failure = make_identity()
        fact_failure.fact_source.failure = RuntimeError("fact source down")
        failing = build_api_harness(memory_postgres, identity=fact_failure)
    with failing.client:
        unavailable_facts = failing.client.get(
            f"{BASE}/memory-spaces/{SPACE}", headers=api_headers(assertion=fact_failure.assertion)
        )
        assert unavailable_facts.status_code == HTTPStatus.UNAUTHORIZED
        assert _problem(unavailable_facts)["code"] == "authentication_required"
    without_verifier = build_api_harness(memory_postgres, with_verifier=False)
    without_verifier.services.actor_verifier = None
    with without_verifier.client:
        no_verifier = without_verifier.client.get(
            f"{BASE}/memory-spaces/{SPACE}", headers=api_headers(assertion=identity.assertion)
        )
        assert no_verifier.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert _problem(no_verifier)["code"] == "actor_verification_unavailable"
        caller_only = without_verifier.client.get(
            f"{BASE}/memory-spaces/{SPACE}", headers=api_headers()
        )
        assert caller_only.status_code == HTTPStatus.NOT_FOUND
        assert _problem(caller_only)["code"] == "space_not_found"


def test_missing_services_is_503(memory_postgres: MemoryPostgres) -> None:
    app = FastAPI()
    app.include_router(router)
    app.state.memory_caller_scope_authenticator = CallerScopeAuthenticator(
        key=HMAC_KEY, clock=lambda: NOW
    )
    client = TestClient(app)
    response = client.get(f"{BASE}/memory-spaces/{SPACE}", headers=api_headers())
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert _problem(response)["code"] == "space_unavailable"
    capabilities = client.get(f"{BASE}/memory/capabilities", headers=api_headers())
    assert capabilities.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert _problem(capabilities)["code"] == "space_unavailable"


def _assert_revisions_openapi_contract(spec: dict[str, Any], generated: dict[str, Any]) -> None:
    parameters = spec["components"]["parameters"]
    assert {"CallerId", "SpaceId", "ItemId", "TaskId", "AfterRevision", "PageSize"} <= set(
        parameters
    )
    revisions_path = "/api/v1/callers/{caller_id}/memory-items/{item_id}/revisions"
    revisions_operation = spec["paths"][revisions_path]["get"]
    assert revisions_operation["operationId"] == "read_revisions"
    assert set(revisions_operation["responses"]) >= {"200", "401", "403", "404", "422", "503"}
    assert revisions_operation["responses"]["422"] == {
        "$ref": "#/components/responses/InvalidRequest"
    }
    parameter_refs = {parameter["$ref"] for parameter in revisions_operation["parameters"]}
    assert "#/components/parameters/AfterRevision" in parameter_refs
    assert "#/components/parameters/PageSize" in parameter_refs
    after_revision = parameters["AfterRevision"]
    assert after_revision["name"] == "after_revision"
    assert after_revision["in"] == "query"
    assert after_revision["required"] is False
    assert after_revision["schema"] == {
        "type": "integer",
        "minimum": 0,
        "maximum": BIGINT_MAX,
        "default": 0,
    }
    page_size = parameters["PageSize"]
    assert page_size["name"] == "page_size"
    assert page_size["in"] == "query"
    assert page_size["required"] is False
    assert page_size["schema"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": 100,
        "default": 100,
    }
    generated_revisions = generated["paths"][revisions_path]["get"]
    generated_query = {
        parameter["name"]: parameter["schema"]
        for parameter in generated_revisions["parameters"]
        if parameter["in"] == "query"
    }
    assert set(generated_query) == {"after_revision", "page_size"}
    for name, documented in (("after_revision", after_revision), ("page_size", page_size)):
        assert generated_query[name]["type"] == documented["schema"]["type"]
        assert generated_query[name]["minimum"] == documented["schema"]["minimum"]
        assert generated_query[name]["maximum"] == documented["schema"]["maximum"]
        assert generated_query[name]["default"] == documented["schema"]["default"]
    revision_list = spec["components"]["schemas"]["RevisionList"]
    assert revision_list["required"] == ["item_id", "revisions", "next_after_revision"]
    next_cursor = revision_list["properties"]["next_after_revision"]
    assert next_cursor["type"] == ["integer", "null"]
    assert next_cursor["minimum"] == 1
    generated_list = generated["components"]["schemas"]["RevisionListOut"]
    assert "next_after_revision" in generated_list["required"]
    assert "分页" in spec["components"]["responses"]["RevisionList"]["description"]
    assert "查询" in spec["components"]["responses"]["InvalidRequest"]["description"]


def test_openapi_contract_matches_router() -> None:
    spec = yaml.safe_load((CONTRACTS / "openapi" / "memory.yaml").read_text(encoding="utf-8"))
    app = FastAPI()
    app.include_router(router)
    generated = app.openapi()
    spec_operations = {
        (path, method): operation["operationId"]
        for path, item in spec["paths"].items()
        for method, operation in item.items()
    }
    router_operations = {
        (path, method): operation["operationId"]
        for path, item in generated["paths"].items()
        for method, operation in item.items()
    }
    assert spec_operations == router_operations
    assert spec["openapi"] == "3.1.0"
    assert spec["components"]["securitySchemes"]["callerScope"]["name"] == SCOPE_HEADER
    assert {"CallerId", "SpaceId", "ItemId", "TaskId"} <= set(spec["components"]["parameters"])
    problem = spec["components"]["schemas"]["Problem"]
    assert set(problem["required"]) >= PROBLEM_KEYS
    for name in ("Space", "Episode", "Item", "Revision", "SearchPage", "Task", "ExportDocument"):
        assert name in spec["components"]["schemas"]
    _assert_revisions_openapi_contract(spec, generated)
    capabilities_path = "/api/v1/callers/{caller_id}/memory/capabilities"
    operation = spec["paths"][capabilities_path]["get"]
    assert operation["operationId"] == "read_capabilities"
    assert set(operation["responses"]) >= {"200", "401", "403", "404", "503"}
    assert operation["responses"]["200"] == {"$ref": "#/components/responses/Capabilities"}
    schema = spec["components"]["schemas"]["Capabilities"]
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(EXPECTED_CAPABILITIES)
    properties = schema["properties"]
    assert properties["provider_id"] == {"$ref": "#/components/schemas/Identifier"}
    assert properties["supports_vector_search"] == {"type": "boolean"}
    assert properties["supports_extraction"] == {"type": "boolean"}
    assert properties["supports_external_forget"] == {"type": "boolean"}
    assert properties["max_top_k"]["minimum"] == 1
    assert properties["max_top_k"]["maximum"] == MAX_TOP_K_BOUND
    assert properties["protocol_version"]["pattern"] == r"^[1-9][0-9]*\.[0-9]+\.[0-9]+$"
    response = spec["components"]["responses"]["Capabilities"]
    assert response["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/Capabilities"
    }


def test_request_id_is_echoed_or_replaced(api: ApiHarness) -> None:
    echoed = api.client.get(
        f"{BASE}/memory-spaces/{SPACE}", headers=api_headers(request_id="req-123")
    )
    assert _problem(echoed)["request_id"] == "req-123"
    replaced = api.client.get(
        f"{BASE}/memory-spaces/{SPACE}", headers=api_headers(request_id="bad id")
    )
    assert _problem(replaced)["request_id"] != "bad id"


def _openapi_problem_details_item_schema() -> dict[str, Any]:
    spec = yaml.safe_load((CONTRACTS / "openapi" / "memory.yaml").read_text(encoding="utf-8"))
    problem = spec["components"]["schemas"]["Problem"]
    item_schema = cast(dict[str, Any], problem["properties"]["details"]["items"])
    assert item_schema["required"] == ["code", "message"]
    return item_schema


def _assert_details_match_contracts(body: dict[str, Any]) -> None:
    validate_contract(body, _load("common/problem-details.schema.json"))
    item_schema = _openapi_problem_details_item_schema()
    assert body["details"]
    for item in body["details"]:
        validate_contract(item, item_schema)
        assert set(item) <= {"field", "code", "message"}


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", f"{BASE}/memory-spaces", {"space_id": SPACE, "retention_days": None}),
        ("post", f"{BASE}/memory-spaces/{SPACE}/episodes", {"actor": {"kind": "user", "ref": "u"}}),
        ("post", f"{BASE}/memory-items", {"space_id": SPACE, "kind": "semantic"}),
        ("patch", f"{BASE}/memory-items/{ABSENT}", {"expected_revision": 1, "reason": "r"}),
        ("delete", f"{BASE}/memory-items/{ABSENT}", {"reason": "r"}),
        (
            "post",
            f"{BASE}/memory-items/{ABSENT}/revisions/1:resolve",
            {"resolution": "accepted", "expected_current_revision": 1, "reason": "r"},
        ),
        ("post", f"{BASE}/memory-search:query", {"space_id": SPACE}),
        ("post", f"{BASE}/memory-spaces/{SPACE}:forget", {"reason": "r"}),
        ("post", f"{BASE}/memory-spaces/{SPACE}:export", {"max_items": 1}),
    ],
)
def test_invalid_top_level_body_is_422_problem_matching_contracts(
    api: ApiHarness, method: str, path: str, body: dict[str, Any]
) -> None:
    headers = api_headers(idempotency_key="k")
    for payload in (None, "{not json", {"unexpected_top_level": True}):
        response = api.client.request(
            method.upper(),
            path,
            headers=headers,
            json=payload if isinstance(payload, dict) else None,
            content=None if isinstance(payload, dict) else payload,
        )
        assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY, (
            path,
            payload,
            response.text,
        )
        problem = response.json()
        assert problem["code"] == "invalid_request"
        _assert_details_match_contracts(problem)


def test_openapi_declares_review_hardening() -> None:
    spec = yaml.safe_load((CONTRACTS / "openapi" / "memory.yaml").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for path, method in (
        ("/api/v1/callers/{caller_id}/memory-items", "post"),
        ("/api/v1/callers/{caller_id}/memory-items/{item_id}", "delete"),
        ("/api/v1/callers/{caller_id}/memory-spaces/{space_id}:forget", "post"),
    ):
        assert "409" in paths[path][method]["responses"], (path, method)
    conflict = spec["components"]["responses"]["Conflict"]["description"]
    assert "idempotency_key_conflict" in conflict
    download = paths["/api/v1/callers/{caller_id}/memory/tasks/{task_id}/export"]["get"]
    assert "403" in download["responses"]
    assert "memory:admin" in download["description"]
    search = spec["components"]["schemas"]["SearchIn"]["properties"]
    for name in ("user", "agent", "session"):
        assert "403 scope_violation" in search[name]["description"], name
    assert "NUL" in search["query"]["description"]
    episode = spec["components"]["schemas"]["EpisodeAppendIn"]["properties"]
    assert "NUL" in episode["source_ref"]["description"]
    assert "NUL" in episode["content"]["description"]
    assert "NUL" in episode["actor"]["properties"]["ref"]["description"]
