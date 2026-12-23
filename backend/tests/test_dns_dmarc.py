import pytest

from dmarc.dnscheck.dmarc_record import check_dmarc
from dmarc.dnscheck.resolver import FakeResolver


def codes(findings):
    return {f.code for f in findings}


def run(records, extra=None, domain="example.com", temp=None):
    r = FakeResolver(temp_errors=temp)
    for rec in records:
        r.add(f"_dmarc.{domain}", "TXT", rec)
    for (name, typ), vals in (extra or {}).items():
        r.add(name, typ, *vals)
    return check_dmarc(domain, r)


def test_valid_reject():
    res, f = run(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s"])
    assert res["effective_policy"] == "reject" and res["rua"] == ["dmarc@example.com"]
    assert codes(f) == {"dmarc.p_reject"}


def test_missing():
    _, f = run([])
    assert "dmarc.missing" in codes(f)


def test_non_dmarc_txt_ignored():
    _, f = run(["google-site-verification=abc", "v=DMARC1; p=none; rua=mailto:d@example.com"])
    assert "dmarc.multiple" not in codes(f) and "dmarc.p_none" in codes(f)


def test_multiple_records():
    res, f = run(["v=DMARC1; p=none", "v=DMARC1; p=reject"])
    [m] = [x for x in f if x.code == "dmarc.multiple"]
    assert m.severity == "error" and "ignore" in m.message and len(m.detail["records"]) == 2


@pytest.mark.parametrize("rec,code", [
    ("v=DMARC1; p=block", "dmarc.invalid_value"),
    ("v=DMARC1; p=none; t=maybe; rua=mailto:d@example.com", "dmarc.invalid_value"),
    ("v=DMARC1; p=none; psd=x; rua=mailto:d@example.com", "dmarc.invalid_value"),
    ("v=DMARC1; p=none; adkim=x", "dmarc.invalid_value"),
    ("v=DMARC1; p=none; fo=2", "dmarc.invalid_value"),
    ("v=DMARC1; p=none; rua=dmarc@example.com", "dmarc.invalid_uri"),
    ("v=DMARC1; p=none; rue=mailto:x@example.com", "dmarc.unknown_tag"),
    ("v=DMARC1; p=none; garbage", "dmarc.syntax"),
    ("v=DMARC1; rua=mailto:x@example.com", "dmarc.p_missing"),
    ("v=DMARC1; p=none", "dmarc.no_rua"),
    ("v=DMARC1; p=quarantine; pct=25; rua=mailto:d@example.com", "dmarc.historic_tag"),
    ("v=DMARC1; p=none; ri=3600; rf=afrf; rua=mailto:d@example.com", "dmarc.historic_tag"),
    ("v=DMARC1; p=reject; np=none; rua=mailto:d@example.com", "dmarc.np_weaker"),
    ("v=DMARC1; p=none; t=y; rua=mailto:d@example.com", "dmarc.testing_no_effect"),
    ("v=DMARC1; p=reject; psd=y; rua=mailto:d@example.com", "dmarc.psd_yes"),
    ("v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com", "dmarc.sp_weaker"),
    ("v=DMARC1; p=none; rua=mailto:d@example.com; ruf=mailto:d@example.com", "dmarc.ruf_fo"),
])
def test_problems(rec, code):
    _, f = run([rec])
    assert code in codes(f)


def test_dmarcbis_tags_accepted():
    _, f = run(["v=DMARC1; p=reject; np=reject; t=n; psd=n; rua=mailto:d@example.com"])
    assert "dmarc.unknown_tag" not in codes(f)


def test_external_destination_verification():
    rec = "v=DMARC1; p=none; rua=mailto:reports@vendor.example,mailto:dmarc@example.com!10m; ruf=mailto:f@other.example"
    res, f = run([rec], {("example.com._report._dmarc.vendor.example", "TXT"): ["v=DMARC1"]})
    assert res["external_destinations"] == {"vendor.example": True, "other.example": False}
    [e] = [x for x in f if x.code == "dmarc.external_unverified"]
    assert e.detail["record_name"] == "example.com._report._dmarc.other.example"
    assert res["rua"] == ["reports@vendor.example", "dmarc@example.com"]


def test_subdomain_inherits_org_policy():
    r = FakeResolver().add("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com")
    res, f = check_dmarc("mail.example.com", r)
    assert res["inherited"] and res["effective_policy"] == "quarantine"
    assert "dmarc.inherited" in codes(f)


def test_temp_error():
    _, f = run([], temp={"_dmarc.example.com"})
    assert codes(f) == {"dmarc.dns_error"}


def test_ruf_with_fo1_no_hint():
    _, f = run(["v=DMARC1; p=none; rua=mailto:d@example.com; ruf=mailto:d@example.com; fo=1"])
    assert "dmarc.ruf_fo" not in codes(f)


# --- RFC 9989 -------------------------------------------------------------------------

def test_historic_tags_are_not_unknown_and_give_advice():
    _, f = run(["v=DMARC1; p=quarantine; pct=0; rua=mailto:d@example.com"])
    [h] = [x for x in f if x.code == "dmarc.historic_tag"]
    assert "RFC 9989" in h.message and "t=y" in h.fix and "dmarc.unknown_tag" not in codes(f)
    _, f = run(["v=DMARC1; p=quarantine; pct=50; rua=mailto:d@example.com"])
    [h] = [x for x in f if x.code == "dmarc.historic_tag"]
    assert h.fix.startswith("Remove pct")


@pytest.mark.parametrize("p,applied", [("quarantine", "none"), ("reject", "quarantine")])
def test_testing_mode_applies_one_level_lower(p, applied):
    res, f = run([f"v=DMARC1; p={p}; t=y; rua=mailto:d@example.com"])
    [t] = [x for x in f if x.code == "dmarc.testing"]
    assert res["testing"] is True and t.detail == {"applied": applied}
    res, f = run([f"v=DMARC1; p={p}; t=n; rua=mailto:d@example.com"])
    assert res["testing"] is False and "dmarc.testing" not in codes(f)


def test_tree_walk_names():
    from dmarc.dnscheck.dmarc_record import tree_walk_names

    assert tree_walk_names("a.mail.example.com") == ["a.mail.example.com", "mail.example.com", "example.com", "com"]
    # The example of RFC 9989 section 4.10: never more than eight queries.
    long = tree_walk_names("a.b.c.d.e.f.g.h.i.j.mail.example.com")
    assert long == ["a.b.c.d.e.f.g.h.i.j.mail.example.com", "g.h.i.j.mail.example.com", "h.i.j.mail.example.com",
                    "i.j.mail.example.com", "j.mail.example.com", "mail.example.com", "example.com", "com"]
    assert len(tree_walk_names("1.2.3.4.5.6.7.8")) == 8


def test_tree_walk_stops_at_psd_and_queries_at_most_eight_names():
    r = FakeResolver().add("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; psd=n; rua=mailto:d@example.com")
    res, _ = check_dmarc("a.b.c.d.e.f.g.h.i.j.mail.example.com", r)
    queried = [n for n, t in r.queries if n.startswith("_dmarc.")]
    assert len(queried) == 7 and "_dmarc.com" not in queried  # psd=n at example.com stops the walk
    assert res["policy_domain"] == "example.com" and res["org_domain"] == "example.com"


@pytest.mark.parametrize("records,domain,org", [
    # RFC 9989 section 4.10.2 examples
    ({"mail.example.com": "v=DMARC1; p=none", "example.com": "v=DMARC1; p=none"}, "a.mail.example.com", "example.com"),
    ({"mail.example.com": "v=DMARC1; p=none; psd=n"}, "a.mail.example.com", "mail.example.com"),
    ({"com": "v=DMARC1; p=none; psd=y"}, "a.mail.example.com", "example.com"),
    ({}, "a.mail.example.com", "a.mail.example.com"),
])
def test_organizational_domain_selection(records, domain, org):
    from dmarc.dnscheck.dmarc_record import org_domain_from_walk, tree_walk

    r = FakeResolver()
    for name, txt in records.items():
        r.add(f"_dmarc.{name}", "TXT", txt)
    steps, err = tree_walk(domain, r)
    assert err is None and org_domain_from_walk(domain, steps) == org


def test_policy_from_public_suffix_domain():
    r = FakeResolver().add("_dmarc.example", "TXT", "v=DMARC1; p=reject; np=reject; psd=y; rua=mailto:psd@registry.example")
    res, f = check_dmarc("shop.example", r)
    assert res["inherited"] and res["psd"] and res["policy_domain"] == "example"
    assert res["org_domain"] == "shop.example" and "public suffix domain" in [x for x in f if x.code == "dmarc.inherited"][0].message


def test_tree_walk_and_public_suffix_list_differ():
    """A record with psd=n on a subdomain makes that subdomain its own organizational domain."""
    r = FakeResolver().add("_dmarc.mail.example.com", "TXT", "v=DMARC1; p=reject; psd=n; rua=mailto:d@example.com")
    r.add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:d@example.com")
    res, f = check_dmarc("mail.example.com", r)
    [d] = [x for x in f if x.code == "dmarc.org_domain_differs"]
    assert d.detail == {"tree_walk": "mail.example.com", "public_suffix_list": "example.com"}
    assert res["tree_walk"][0] == {"name": "_dmarc.mail.example.com", "records": 1}


def test_same_org_domain_no_warning():
    _, f = run(["v=DMARC1; p=reject; rua=mailto:d@example.com"])
    assert "dmarc.org_domain_differs" not in codes(f)


def test_temp_error_during_walk():
    r = FakeResolver(temp_errors={"_dmarc.example.com"})
    _, f = check_dmarc("mail.example.com", r)
    assert codes(f) == {"dmarc.dns_error"}
