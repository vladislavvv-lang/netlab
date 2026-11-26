"""ACL: первое совпадение, неявный deny, текст конфигурации, поиск «мёртвых» строк.
Первые тесты повторяют заготовку преподавателя (t03_netlab)."""
from hypothesis import given, settings
from hypothesis import strategies as st

from app.acl import acl_decision, covers, first_match, lint, numbered, render_acl
from app.domain import AclEntry
from tests.conftest import GUEST_IN, INTERNET_IN, SERVERS_IN

DEFAULT_ACL = [
    AclEntry("permit", "tcp", "10.0.10.0/24", "10.0.20.0/24", 443),
    AclEntry("deny", "ip", "10.0.10.0/24", "10.0.20.0/24"),
    AclEntry("permit", "ip", "0.0.0.0/0", "0.0.0.0/0"),
]


def test_first_match_wins():
    assert acl_decision(DEFAULT_ACL, "tcp", "10.0.10.5", "10.0.20.7", 443) == "permit"
    assert acl_decision(DEFAULT_ACL, "tcp", "10.0.10.5", "10.0.20.7", 22) == "deny"


def test_implicit_deny():
    acl = [AclEntry("permit", "tcp", "10.0.0.0/8", "10.0.0.0/8", 80)]
    assert acl_decision(acl, "tcp", "1.1.1.1", "2.2.2.2", 80) == "deny"
    assert first_match(acl, "tcp", "1.1.1.1", "2.2.2.2", 80) == ("deny", None)


def test_render_acl_contains_wildcards():
    text = render_acl("X", [AclEntry("permit", "tcp", "10.0.10.0/24", "0.0.0.0/0", 443)])
    assert "10.0.10.0 0.0.0.255 any eq 443" in text


def test_render_uses_own_numbers_host_keyword_and_remarks():
    text = render_acl("SERVERS-IN", SERVERS_IN)
    assert " 20 permit udp 10.0.0.0 0.0.255.255 host 10.0.20.53 eq 53" in text.split("\n")
    assert " remark DNS" in text.split("\n")


def test_numbering_by_ten_when_seq_not_set():
    assert [n for n, _ in numbered(DEFAULT_ACL)] == [10, 20, 30]


def test_port_zero_in_entry_means_any_port():
    acl = [AclEntry("deny", "tcp", "0.0.0.0/0", "10.0.20.0/24")]
    assert acl_decision(acl, "tcp", "10.0.10.5", "10.0.20.1", 3389) == "deny"


def test_tcp_entry_does_not_match_udp_or_icmp():
    acl = [AclEntry("permit", "tcp", "0.0.0.0/0", "0.0.0.0/0", 53)]
    assert acl_decision(acl, "udp", "10.0.10.5", "10.0.20.53", 53) == "deny"
    assert acl_decision(acl, "icmp", "10.0.10.5", "10.0.20.53") == "deny"


def test_network_boundaries():
    acl = [AclEntry("permit", "ip", "10.0.40.0/24", "0.0.0.0/0")]
    assert acl_decision(acl, "ip", "10.0.40.0", "8.8.8.8") == "permit"
    assert acl_decision(acl, "ip", "10.0.40.255", "8.8.8.8") == "permit"
    assert acl_decision(acl, "ip", "10.0.41.0", "8.8.8.8") == "deny"


def test_covers():
    wide = AclEntry("permit", "ip", "10.0.0.0/8", "0.0.0.0/0")
    narrow = AclEntry("deny", "tcp", "10.0.40.0/24", "10.0.20.0/24", 22)
    assert covers(wide, narrow) and not covers(narrow, wide)
    assert not covers(AclEntry("permit", "tcp", "0.0.0.0/0", "0.0.0.0/0", 443), narrow)


def test_lint_finds_shadowed_deny_in_guest_acl():
    problems = lint(GUEST_IN)
    assert len(problems) == 1 and problems[0].startswith("строка 20") and "строка 10" in problems[0]


def test_lint_reports_redundant_line_and_accepts_good_lists():
    acl = [AclEntry("deny", "ip", "10.0.0.0/8", "0.0.0.0/0", 0, 10),
           AclEntry("deny", "tcp", "10.0.1.0/24", "0.0.0.0/0", 22, 20)]
    assert lint(acl) == ["строка 20 лишняя: её полностью перекрывает строка 10"]
    assert lint(SERVERS_IN) == [] and lint(INTERNET_IN) == [] and lint(GUEST_IN[1:]) == []


NETS = ["0.0.0.0/0", "10.0.0.0/8", "10.0.10.0/24", "10.0.20.0/24", "10.0.40.0/24", "10.0.20.15/32"]
ENTRY = st.builds(AclEntry, st.sampled_from(["permit", "deny"]), st.sampled_from(["ip", "tcp", "udp"]),
                  st.sampled_from(NETS), st.sampled_from(NETS), st.sampled_from([0, 22, 443]))
HOSTS = ["10.0.10.5", "10.0.20.15", "10.0.20.7", "10.0.40.9", "8.8.8.8"]


@settings(max_examples=80, deadline=None)
@given(st.lists(ENTRY, min_size=1, max_size=6), st.sampled_from(["tcp", "udp"]), st.sampled_from(HOSTS),
       st.sampled_from(HOSTS), st.sampled_from([22, 443, 53]))
def test_removing_dead_lines_never_changes_decision(acl, proto, src, dst, port):
    """Свойство: строки, которые lint называет мёртвыми, можно удалить - решение ACL не изменится."""
    acl = [AclEntry(e.action, e.proto, e.src, e.dst, e.port, (i + 1) * 10) for i, e in enumerate(acl)]
    dead = {int(p.split()[1]) for p in lint(acl)}
    alive = [e for e in acl if e.seq not in dead]
    assert acl_decision(acl, proto, src, dst, port) == acl_decision(alive, proto, src, dst, port)
