"""Package-boundary tests for optional framework adapters."""

import subprocess
import sys
from pathlib import Path

from access_gate.adapters.django import DjangoAuthorizer


def test_django_adapter_is_explicit():
    assert DjangoAuthorizer.__module__ == "access_gate.adapters.django"


def test_core_import_does_not_require_django():
    source = Path(__file__).resolve().parents[1] / "src"
    script = f"""
import builtins
import sys
sys.path.insert(0, {str(source)!r})
original_import = builtins.__import__
def guarded_import(name, *args, **kwargs):
    if name == 'django' or name.startswith('django.'):
        raise AssertionError('AccessGate core imported Django')
    return original_import(name, *args, **kwargs)
builtins.__import__ = guarded_import
from access_gate import AuthorizationEngine, RolePolicy, Subject
engine = AuthorizationEngine([RolePolicy({{'reader'}}, actions={{'record.read'}})])
assert engine.authorize(Subject('user-1', roles=frozenset({{'reader'}})), 'record.read').allowed
"""
    subprocess.run([sys.executable, "-c", script], check=True)


OPTIONAL_PACKAGES = (
    "django",
    "rest_framework",
    "fastapi",
    "starlette",
    "flask",
    "sqlalchemy",
    "cryptography",
    "prometheus_client",
    "opentelemetry",
)


def test_the_core_the_command_and_the_audit_sinks_import_no_optional_package():
    source = Path(__file__).resolve().parents[1] / "src"
    script = f"""
import builtins
import sys
sys.path.insert(0, {str(source)!r})
optional = {OPTIONAL_PACKAGES!r}
original_import = builtins.__import__
def guarded_import(name, *args, **kwargs):
    if name.split('.')[0] in optional:
        raise AssertionError('AccessGate imported ' + name)
    return original_import(name, *args, **kwargs)
builtins.__import__ = guarded_import
import access_gate
import access_gate.cli
import access_gate.filtering
import access_gate.observability
import access_gate.siem
import access_gate.testing
from access_gate.observability import CallbackMetricsSink, LoggingAuditSink
seen = []
engine = access_gate.AuthorizationEngine(
    [access_gate.RolePolicy({{'reader'}}, actions={{'record.read'}})],
    audit_sink=CallbackMetricsSink(lambda *labels: seen.append(labels)),
)
reader = access_gate.Subject('user-1', roles=frozenset({{'reader'}}))
assert engine.authorize(reader, 'record.read').allowed
assert seen == [('allow', 'record.read', 'role')], seen
LoggingAuditSink()
import io
assert access_gate.cli.main(['schema', 'cases'], stdout=io.StringIO()) == 0
assert not [name for name in sys.modules if name.split('.')[0] in optional]
"""
    subprocess.run([sys.executable, "-c", script], check=True)
