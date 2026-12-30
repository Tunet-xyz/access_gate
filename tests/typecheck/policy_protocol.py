"""Type-checked by tests/test_typing.py: built-in policies must satisfy ``Policy``.

The built-in policy sources and sequence stores must satisfy their protocols too.
"""

from __future__ import annotations

from access_gate import (
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    CallablePolicySource,
    Decision,
    FilePolicySource,
    FileSequenceStore,
    FunctionPolicy,
    MemorySequenceStore,
    OwnerPolicy,
    Policy,
    PolicySource,
    RoleActionsPolicy,
    RoleHierarchy,
    RolePolicy,
    SequenceStore,
    SessionAssurancePolicy,
    SubjectAttribute,
    TenantBoundaryPolicy,
)


def abstain(request: AuthorizationRequest) -> Decision | None:
    return None


class ClassAttributePolicy:
    name = "class-attribute"

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        return None


policies: list[Policy] = [
    AuthenticatedPolicy(actions={"records.read"}),
    SessionAssurancePolicy(actions={"records.read"}),
    AttributePolicy(SubjectAttribute("tenant").equals("acme"), actions={"records.read"}),
    RolePolicy({"reader"}, actions={"records.read"}),
    RolePolicy(
        {"reader"},
        actions={"records.list"},
        hierarchy=RoleHierarchy({"editor": {"reader"}}),
        name="inherited",
    ),
    RoleActionsPolicy({"reader": {"records.read"}}),
    OwnerPolicy(actions={"records.read"}),
    TenantBoundaryPolicy(actions={"records.read"}),
    FunctionPolicy("function", abstain, actions={"records.read"}),
    ClassAttributePolicy(),
]
engine = AuthorizationEngine(policies)
inline_engine = AuthorizationEngine([RolePolicy({"admin"}, actions={"users.list"})])

sources: list[PolicySource] = [
    FilePolicySource("policies.signed.json"),
    CallablePolicySource(lambda: "{}"),
]
stores: list[SequenceStore] = [FileSequenceStore("policy-sequence"), MemorySequenceStore()]
