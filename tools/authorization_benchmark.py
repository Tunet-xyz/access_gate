"""Repeatable performance and resource budgets for security-critical paths."""

from __future__ import annotations

import argparse
import json
import sys
import time
import tracemalloc
from dataclasses import asdict, dataclass

from access_gate import (
    SUBJECT_ID,
    AllOf,
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    ContextAttribute,
    Decision,
    Effect,
    FieldType,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceSchema,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.abac import MAX_COLLECTION_ITEMS, AttributeRef, AttributeSource


@dataclass(frozen=True)
class BenchmarkConfig:
    collection_items: int = 10_000
    indexed_policies: int = 10_000
    decisions: int = 1_000
    repeats: int = 5


@dataclass(frozen=True)
class BenchmarkBudgets:
    collection_seconds: float = 0.5
    engine_build_seconds: float = 5.0
    indexed_decisions_seconds: float = 1.0
    peak_memory_mib: float = 128.0
    colliding_collection_seconds: float = 0.5
    attribute_decisions_seconds: float = 0.5
    filters_seconds: float = 2.0


def _best_seconds(operation: object, repeats: int) -> float:
    if not callable(operation):
        raise TypeError("operation must be callable.")
    samples: list[float] = []
    for _ in range(repeats):
        started = time.perf_counter()
        operation()
        samples.append(time.perf_counter() - started)
    return min(samples)


def _require_allow(decision: Decision | None, policy: str) -> None:
    if decision is None or not decision.allowed or decision.policy != policy:
        raise RuntimeError(f"benchmark expected an allow from {policy!r}, got {decision!r}.")


def _document_engine() -> tuple[AuthorizationEngine, AuthorizationRequest]:
    """Four policies with six comparisons, about what an application has for one action."""

    subject, resource = SubjectAttribute, ResourceAttribute
    engine = AuthorizationEngine(
        [
            TenantBoundaryPolicy(),
            AttributePolicy(
                AllOf(
                    AttributeRef(AttributeSource.SUBJECT, "roles").contains("editor"),
                    subject("department").equals(resource("department")),
                    resource("status").is_in(["draft", "published"]),
                    subject("level").greater_than_or_equal(2),
                ),
                actions={"document.edit"},
                on_no_match=MissEffect.ABSTAIN,
                name="editors",
            ),
            AttributePolicy(
                resource("legal_hold").equals(True),
                actions={"document.edit"},
                match_effect=Effect.DENY,
                name="legal hold",
            ),
            AttributePolicy(
                ContextAttribute("device.trusted").not_equals(True),
                match_effect=Effect.DENY,
                name="device",
            ),
        ]
    )
    attributes = {"tenant_id": "t-1", "department": "finance"}
    request = AuthorizationRequest(
        Subject(
            "benchmark-subject",
            roles=frozenset({"editor", "reader"}),
            attributes={**attributes, "level": 3},
        ),
        "document.edit",
        Resource("document", "d-1", {**attributes, "status": "draft", "legal_hold": False}),
        context={"method": "POST", "device": {"trusted": True}},
    )
    return engine, request


def _document_list() -> tuple[AuthorizationEngine, Subject, ResourceSchema]:
    """Four policies about owners, shares, groups and labels, for a member of 20 groups."""

    resource = ResourceAttribute
    engine = AuthorizationEngine(
        [
            TenantBoundaryPolicy(),
            OwnerPolicy(on_miss=MissEffect.ABSTAIN),
            AttributePolicy(
                (
                    resource("readers").contains(SUBJECT_ID)
                    | resource("groups").intersects(SubjectAttribute("groups"))
                )
                & resource("status").not_equals("draft"),
                on_no_match=MissEffect.ABSTAIN,
                name="shared",
            ),
            AttributePolicy(
                resource("status").is_in(["published", "archived"])
                & resource("level").less_than(3),
                on_no_match=MissEffect.ABSTAIN,
                name="public",
            ),
        ]
    )
    schema = ResourceSchema(
        "document",
        {
            "tenant_id": ResourceField("tenant_id", FieldType.STRING),
            "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT),
            "status": ResourceField("status", FieldType.STRING, nullable=False),
            "level": ResourceField("level", FieldType.INTEGER),
            "readers": ResourceField("readers", FieldType.INTEGER_TEXT, nullable=False, many=True),
            "groups": ResourceField("groups", FieldType.STRING, nullable=False, many=True),
        },
    )
    groups = [f"group-{number}" for number in range(20)]
    return engine, Subject("7", attributes={"tenant_id": "t-1", "groups": groups}), schema


def run_benchmarks(config: BenchmarkConfig | None = None) -> dict[str, float]:
    """Measure bounded collection matching, the evaluation of requests and filters for lists."""

    config = config or BenchmarkConfig()
    if min(
        config.collection_items,
        config.indexed_policies,
        config.decisions,
        config.repeats,
    ) <= 0:
        raise ValueError("benchmark sizes and repeats must be positive.")
    if config.collection_items > MAX_COLLECTION_ITEMS:
        raise ValueError("collection_items must not exceed the ABAC collection size limit.")

    # Both operands hold exactly collection_items values and share one, so the
    # timed comparison runs to completion instead of stopping at a bound check.
    values = list(range(config.collection_items))
    overlap = list(range(config.collection_items - 1, config.collection_items * 2 - 1))
    request = AuthorizationRequest(
        Subject("benchmark-subject"),
        "records.read",
        context={"left": values, "right": overlap},
    )
    collection_policy = AttributePolicy(
        ContextAttribute("left").intersects(ContextAttribute("right")),
        name="collection",
    )
    _require_allow(collection_policy.evaluate(request), "collection")
    collection_seconds = _best_seconds(
        lambda: collection_policy.evaluate(request),
        config.repeats,
    )

    # The worst a caller can send: all of these integers have the same hash, so
    # that Python compares each of them with all the others to make a set.
    modulus = sys.hash_info.modulus
    colliding = AuthorizationRequest(
        Subject("benchmark-subject"),
        "records.read",
        context={
            "left": [modulus * number for number in range(1, config.collection_items + 1)],
            "right": [-1],
        },
    )
    decision = collection_policy.evaluate(colliding)
    if decision is None or decision.allowed:
        raise RuntimeError(f"benchmark expected a denial from 'collection', got {decision!r}.")
    colliding_seconds = _best_seconds(
        lambda: collection_policy.evaluate(colliding),
        config.repeats,
    )

    tracemalloc.start()
    build_started = time.perf_counter()
    policies = [
        FunctionPolicy(
            f"irrelevant-{index}",
            lambda value: Decision.deny("Must not run."),
            actions={f"other.action.{index}"},
        )
        for index in range(config.indexed_policies)
    ]
    policies.append(
        FunctionPolicy(
            "target",
            lambda value: Decision.allow("Allowed.", policy="target"),
            actions={"records.read"},
        )
    )
    engine = AuthorizationEngine(policies)
    engine_build_seconds = time.perf_counter() - build_started
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    decision_request = AuthorizationRequest(Subject("benchmark-subject"), "records.read")
    _require_allow(engine.decide(decision_request), "target")
    indexed_decisions_seconds = _best_seconds(
        lambda: [engine.decide(decision_request) for _ in range(config.decisions)],
        config.repeats,
    )

    documents, document_request = _document_engine()
    _require_allow(documents.decide(document_request), "editors")
    attribute_decisions_seconds = _best_seconds(
        lambda: [documents.decide(document_request) for _ in range(config.decisions)],
        config.repeats,
    )

    lists, member, schema = _document_list()
    rows = lists.resource_filter(member, "document.read", schema)
    if rows.is_never or rows.is_always:
        raise RuntimeError(f"benchmark expected a filter for some rows, got {rows.describe()}.")

    def build_filters() -> None:
        # None of them is kept, as an application keeps none beyond a request.
        for _ in range(config.decisions):
            lists.resource_filter(member, "document.read", schema)

    filters_seconds = _best_seconds(build_filters, config.repeats)
    return {
        "collection_seconds": collection_seconds,
        "engine_build_seconds": engine_build_seconds,
        "indexed_decisions_seconds": indexed_decisions_seconds,
        "peak_memory_mib": peak_bytes / (1024 * 1024),
        "colliding_collection_seconds": colliding_seconds,
        "attribute_decisions_seconds": attribute_decisions_seconds,
        "filters_seconds": filters_seconds,
    }


def enforce_budgets(
    metrics: dict[str, float],
    budgets: BenchmarkBudgets | None = None,
) -> list[str]:
    budgets = budgets or BenchmarkBudgets()
    failures: list[str] = []
    for name, budget in asdict(budgets).items():
        actual = metrics[name]
        if actual > budget:
            failures.append(f"{name}={actual:.6f} exceeded budget={budget:.6f}")
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enforce", action="store_true", help="fail when a budget is exceeded")
    args = parser.parse_args()
    config = BenchmarkConfig()
    budgets = BenchmarkBudgets()
    metrics = run_benchmarks(config)
    result = {
        "schema_version": "access_gate.performance.v1",
        "config": asdict(config),
        "budgets": asdict(budgets),
        "metrics": metrics,
        "failures": enforce_budgets(metrics, budgets),
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.enforce and result["failures"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
