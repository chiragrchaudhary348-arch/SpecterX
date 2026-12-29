"""Unit tests for SpecterX's core logic (version matching, scope guard, models)."""
from specterx.core.models import Confidence, Finding, Host, Service, Severity
from specterx.core.scope import Scope, ScopeError
from specterx.modules.vuln.knownvulns import _matches_spec, _cmp


def test_version_compare():
    assert _cmp("2.4.7", "2.4.10") < 0
    assert _cmp("3.0.25", "3.0.20") > 0
    assert _cmp("1.0", "1.0.0") == 0


def test_version_spec_matching():
    assert _matches_spec("2.3.4", "==2.3.4")
    assert not _matches_spec("2.3.5", "==2.3.4")
    assert _matches_spec("3.0.22", ">=3.0.20,<=3.0.25")
    assert not _matches_spec("3.0.26", ">=3.0.20,<=3.0.25")
    assert _matches_spec("6.6", "<7.7")
    assert not _matches_spec("7.9", "<7.7")


def test_severity_from_cvss():
    assert Severity.from_cvss(10.0) is Severity.CRITICAL
    assert Severity.from_cvss(7.5) is Severity.HIGH
    assert Severity.from_cvss(5.0) is Severity.MEDIUM
    assert Severity.from_cvss(1.0) is Severity.LOW
    assert Severity.from_cvss(0.0) is Severity.INFO


def test_finding_coerces_ints():
    f = Finding(title="x", severity=3, confidence=2)
    assert f.severity is Severity.HIGH
    assert f.confidence is Confidence.LIKELY
    assert f.to_dict()["severity_label"] == "High"


def test_scope_private_allowed_by_default():
    sc = Scope()
    sc.authorise("127.0.0.1")        # loopback -> ok
    sc.authorise("192.168.1.10")     # rfc1918 -> ok


def test_scope_public_denied():
    sc = Scope()
    try:
        sc.authorise("8.8.8.8")
        assert False, "public IP should be denied"
    except ScopeError:
        pass


def test_scope_explicit_allowlist():
    sc = Scope.from_entries(["203.0.113.0/24"], allow_public=False)
    sc.authorise("203.0.113.5")       # in declared scope -> ok
    try:
        sc.authorise("203.0.113.0")   # network addr still in range
    except ScopeError:
        assert False


def test_host_service_helpers():
    h = Host(address="10.0.0.1")
    h.add_service(Service(port=80, name="http"))
    h.add_service(Service(port=443, name="https"))
    assert h.has_port(80, 22)
    assert not h.has_port(22)
    assert h.open_ports == [80, 443]
    assert h.service_on(80).name == "http"
