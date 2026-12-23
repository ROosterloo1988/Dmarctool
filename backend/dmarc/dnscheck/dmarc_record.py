"""DMARC record lookup and validation (RFC 9989).

Policy discovery uses the DNS Tree Walk of RFC 9989 section 4.10 (at most eight queries).
The Public Suffix List is only used for comparison: alignment in stored reports still uses it,
so a difference between the two is reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from dmarc.dnscheck.findings import Finding
from dmarc.dnscheck.resolver import DnsLookupError, Resolver, TempError
from dmarc.parsing.alignment import organizational_domain

KNOWN_TAGS = {"v", "p", "sp", "np", "adkim", "aspf", "fo", "rua", "ruf", "t", "psd"}
# Tags of RFC 7489 that RFC 9989 removed (registered as "historic"); receivers ignore them.
HISTORIC_TAGS = {"pct", "rf", "ri"}
MAX_TREE_WALK = 8  # RFC 9989 section 4.10
POLICIES = {"none", "quarantine", "reject"}
_URI_SIZE = re.compile(r"^(?P<uri>.+?)(?:!(?P<size>\d+[kmgt]?))?$", re.IGNORECASE)


@dataclass
class DmarcRecord:
    raw: str
    tags: dict[str, str] = field(default_factory=dict)
    rua: list[str] = field(default_factory=list)  # e-mail addresses
    ruf: list[str] = field(default_factory=list)

    @property
    def p(self) -> str | None:
        return self.tags.get("p")

    @property
    def testing(self) -> bool:
        return self.tags.get("t") == "y"

    @property
    def psd(self) -> str:
        return self.tags.get("psd", "u")


def _historic(tag: str, value: str) -> Finding:
    if tag == "pct":
        fix = ("Replace pct=0 with t=y (test mode)." if value.strip() == "0"
               else "Remove pct. To enforce step by step, publish the stricter policy with t=y first, then remove t=y.")
    else:
        fix = f"Remove {tag}=; it has no effect."
    return Finding("dmarc", "warning", "dmarc.historic_tag",
                   f"Tag '{tag}' is no longer part of DMARC (RFC 9989) and is ignored by receivers that follow it.",
                   fix, {"tag": tag, "value": value})


def is_dmarc(txt: str) -> bool:
    return re.match(r"^\s*v\s*=\s*DMARC1\s*(;|$)", txt, re.IGNORECASE) is not None


def parse_dmarc(txt: str, findings: list[Finding]) -> DmarcRecord:
    rec = DmarcRecord(raw=txt)
    parts = [p.strip() for p in txt.split(";")]
    for i, part in enumerate(parts):
        if not part:
            continue
        if "=" not in part:
            findings.append(Finding("dmarc", "error", "dmarc.syntax", f"Invalid part '{part}' in the DMARC record.",
                                    "Every part must look like tag=value, separated by semicolons."))
            continue
        k, v = (x.strip() for x in part.split("=", 1))
        k = k.lower()
        if i == 0 and k != "v":
            findings.append(Finding("dmarc", "error", "dmarc.syntax", "The DMARC record must start with v=DMARC1."))
        if k in rec.tags:
            findings.append(Finding("dmarc", "warning", "dmarc.duplicate_tag", f"Tag '{k}' appears more than once; only the first is used."))
            continue
        if k in HISTORIC_TAGS:
            findings.append(_historic(k, v))
        elif k not in KNOWN_TAGS:
            findings.append(Finding("dmarc", "warning", "dmarc.unknown_tag", f"Unknown tag '{k}' is ignored by receivers.",
                                    "Check for typos (e.g. 'rua', 'ruf', 'sp')."))
        rec.tags[k] = v

    def bad(tag: str, expected: str) -> None:
        findings.append(Finding("dmarc", "error", "dmarc.invalid_value",
                                f"Invalid value '{rec.tags[tag]}' for '{tag}' (expected {expected}).",
                                detail={"tag": tag}))

    for tag in ("p", "sp", "np"):
        if tag in rec.tags:
            rec.tags[tag] = rec.tags[tag].lower()
            if rec.tags[tag] not in POLICIES:
                bad(tag, "none, quarantine or reject")
    for tag in ("adkim", "aspf"):
        if tag in rec.tags:
            rec.tags[tag] = rec.tags[tag].lower()
            if rec.tags[tag] not in ("r", "s"):
                bad(tag, "r or s")
    for tag, allowed, expected in (("t", ("y", "n"), "y or n"), ("psd", ("y", "n", "u"), "y, n or u")):
        if tag in rec.tags:
            rec.tags[tag] = rec.tags[tag].lower()
            if rec.tags[tag] not in allowed:
                bad(tag, expected)
    if "fo" in rec.tags and not all(x.strip() in ("0", "1", "d", "s") for x in rec.tags["fo"].split(":")):
        bad("fo", "0, 1, d, s separated by ':'")

    if "p" not in rec.tags:
        if "rua" in rec.tags:
            findings.append(Finding("dmarc", "warning", "dmarc.p_missing",
                                    "The record has no 'p' tag; receivers treat it as p=none.", "Add p=none (or stricter)."))
            rec.tags["p"] = "none"
        else:
            findings.append(Finding("dmarc", "error", "dmarc.p_missing", "The record has no 'p' tag and is ignored.",
                                    "Add p=none (or stricter)."))

    for tag, target in (("rua", rec.rua), ("ruf", rec.ruf)):
        for uri in filter(None, (u.strip() for u in rec.tags.get(tag, "").split(","))):
            m = _URI_SIZE.match(uri)
            u = m["uri"] if m else uri
            if not u.lower().startswith("mailto:") or "@" not in u:
                findings.append(Finding("dmarc", "error", "dmarc.invalid_uri",
                                        f"'{uri}' in {tag} is not a valid mailto: address.",
                                        f"Use {tag}=mailto:address@domain.", {"tag": tag}))
                continue
            target.append(u[7:].strip().lower())
    return rec


def lookup_dmarc(domain: str, resolver: Resolver) -> tuple[list[str], str | None]:
    """Return (DMARC TXT records at _dmarc.<domain>, error)."""
    try:
        return [t for t in resolver.txt(f"_dmarc.{domain}") if is_dmarc(t)], None
    except TempError as exc:
        return [], str(exc)
    except DnsLookupError:
        return [], None


def tree_walk_names(domain: str) -> list[str]:
    """The names a DNS Tree Walk queries for ``domain``, longest first (RFC 9989 section 4.10)."""
    labels = domain.lower().rstrip(".").split(".")
    names = [".".join(labels)]
    rest = labels[1:] if len(labels) < MAX_TREE_WALK else labels[len(labels) - (MAX_TREE_WALK - 1):]
    while rest:
        names.append(".".join(rest))
        rest = rest[1:]
    return names


@dataclass
class WalkStep:
    name: str
    records: list[str]

    @property
    def valid(self) -> bool:
        return len(self.records) == 1  # several records at one name are all discarded

    @property
    def psd(self) -> str:
        if not self.valid:
            return "u"
        tags = dict((k.strip().lower(), v.strip().lower()) for k, _, v in
                    (p.partition("=") for p in self.records[0].split(";") if "=" in p))
        return tags.get("psd", "u") if tags.get("psd") in ("y", "n") else "u"


def tree_walk(domain: str, resolver: Resolver) -> tuple[list[WalkStep], str | None]:
    """Query each name of the walk until a single record with psd=y or psd=n stops it.

    Returns the steps and a temporary DNS error (then the walk is incomplete)."""
    steps: list[WalkStep] = []
    for name in tree_walk_names(domain):
        records, err = lookup_dmarc(name, resolver)
        if err:
            return steps, err
        step = WalkStep(name, records)
        steps.append(step)
        if step.valid and step.psd in ("y", "n"):
            break
    return steps, None


def org_domain_from_walk(domain: str, steps: list[WalkStep]) -> str:
    """Organizational Domain selection of RFC 9989 section 4.10.2."""
    valid = [x for x in steps if x.valid]
    for step in valid:  # longest to shortest
        if step.psd == "n":
            return step.name
        if step.psd == "y" and step.name != domain:
            labels = domain.split(".")
            return ".".join(labels[len(labels) - len(step.name.split(".")) - 1:])
    if valid:
        return min(valid, key=lambda x: len(x.name.split("."))).name
    return domain


def check_dmarc(domain: str, resolver: Resolver) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    result: dict[str, Any] = {"records": [], "policy_domain": domain, "inherited": False}

    steps, err = tree_walk(domain, resolver)
    if err:
        findings.append(Finding("dmarc", "warning", "dmarc.dns_error", f"DNS lookup failed: {err}. Will retry."))
        return result, findings
    org = org_domain_from_walk(domain, steps)
    org_psl = organizational_domain(domain)
    result["org_domain"] = org
    result["org_domain_psl"] = org_psl
    result["tree_walk"] = [{"name": f"_dmarc.{x.name}", "records": len(x.records)} for x in steps]

    # Policy discovery (RFC 9989 section 4.10.1): the Author Domain, else its Organizational
    # Domain, else its PSD.
    found = {x.name: x for x in steps}
    records = found[domain].records if domain in found else []
    if not records:
        psd_step = next((x for x in steps if x.valid and x.psd == "y" and x.name != domain), None)
        for candidate in (found.get(org), psd_step):
            if candidate and candidate.records and candidate.name != domain:
                records = candidate.records
                result["inherited"] = True
                result["policy_domain"] = candidate.name
                result["psd"] = candidate is psd_step and candidate.name != org
                findings.append(Finding("dmarc", "info", "dmarc.inherited",
                                        f"No own DMARC record; {domain} inherits the policy of {candidate.name} "
                                        f"({'public suffix domain' if result['psd'] else 'organizational domain'}; "
                                        "sp= applies, or np= if the domain does not exist)."))
                break
    if org != org_psl:
        findings.append(Finding("dmarc", "warning", "dmarc.org_domain_differs",
                                f"The DNS Tree Walk (RFC 9989) gives {org} as organizational domain; the Public "
                                f"Suffix List gives {org_psl}.",
                                "Receivers that follow RFC 9989 use the Tree Walk. Signet computes alignment in "
                                "reports with the Public Suffix List, so its alignment figures can differ for "
                                "this domain. Check whether a DMARC record with psd= on this or a parent domain "
                                "is intended.",
                                {"tree_walk": org, "public_suffix_list": org_psl}))

    result["records"] = records
    if not records:
        findings.append(Finding("dmarc", "error", "dmarc.missing", f"No DMARC record found at _dmarc.{domain}.",
                                f'Publish a TXT record at _dmarc.{domain}: "v=DMARC1; p=none; rua=mailto:<report address>"'))
        return result, findings
    if len(records) > 1:
        findings.append(Finding("dmarc", "error", "dmarc.multiple",
                                f"There are {len(records)} DMARC records. Receivers then ignore DMARC completely!",
                                f"Remove all but one TXT record at _dmarc.{result['policy_domain']}.",
                                {"records": records}))
        return result, findings

    rec = parse_dmarc(records[0], findings)
    result["tags"] = rec.tags
    result["rua"] = rec.rua
    result["ruf"] = rec.ruf
    p = rec.tags.get("p")
    effective = rec.tags.get("sp", p) if result["inherited"] else p
    result["effective_policy"] = effective

    if effective == "none":
        findings.append(Finding("dmarc", "info", "dmarc.p_none",
                                "Policy is p=none: monitoring only, spoofed mail is still delivered.",
                                "Move to p=quarantine and then p=reject once all legitimate senders pass."))
    elif effective == "quarantine":
        findings.append(Finding("dmarc", "info", "dmarc.p_quarantine", "Policy is p=quarantine: failing mail goes to spam.",
                                "Move to p=reject once the reports show no legitimate failures."))
    elif effective == "reject":
        findings.append(Finding("dmarc", "ok", "dmarc.p_reject", "Policy is p=reject: failing mail is refused."))
    result["testing"] = rec.testing
    if rec.testing and effective in ("quarantine", "reject"):
        lower = "none" if effective == "quarantine" else "quarantine"
        findings.append(Finding("dmarc", "info", "dmarc.testing",
                                f"Test mode (t=y): receivers apply p={lower} instead of p={effective} to failing mail.",
                                "Remove t=y when the reports show no legitimate failures.",
                                {"applied": lower}))
    elif rec.testing:
        findings.append(Finding("dmarc", "info", "dmarc.testing_no_effect",
                                "t=y has no effect with p=none.", "Remove t=y, or use it together with p=quarantine."))
    if p in ("quarantine", "reject") and rec.tags.get("sp") == "none" and not result["inherited"]:
        findings.append(Finding("dmarc", "warning", "dmarc.sp_weaker",
                                "sp=none: subdomains are not protected and can be spoofed.", "Remove sp= or set it equal to p."))
    strength = {"none": 0, "quarantine": 1, "reject": 2}
    np_ = rec.tags.get("np")
    if (p in strength and np_ in strength and strength[np_] < strength[p] and not result["inherited"]):
        findings.append(Finding("dmarc", "warning", "dmarc.np_weaker",
                                f"np={np_}: non-existent subdomains are less protected than the domain itself.",
                                "Remove np= or set it equal to p (or stricter)."))
    if rec.psd == "y":
        findings.append(Finding("dmarc", "warning", "dmarc.psd_yes",
                                "psd=y marks this domain as a public suffix domain (like a TLD).",
                                "Only registries should publish psd=y. Remove it, or use psd=n."))
    if rec.ruf and rec.tags.get("fo", "0").strip() == "0":
        findings.append(Finding("dmarc", "info", "dmarc.ruf_fo",
                                "Failure reports (ruf) are only sent when both SPF and DKIM fail (fo=0, the default).",
                                "Add fo=1 to receive a failure report when SPF or DKIM fails."))
    if not rec.rua:
        findings.append(Finding("dmarc", "warning", "dmarc.no_rua", "No rua= address: you receive no aggregate reports.",
                                "Add rua=mailto:<report address>."))

    # External destination verification (RFC 7489 section 7.1)
    policy_org = organizational_domain(result["policy_domain"])
    verified: dict[str, bool] = {}
    for addr in rec.rua + rec.ruf:
        dest = addr.rsplit("@", 1)[1]
        if organizational_domain(dest) == policy_org or dest in verified:
            continue
        name = f"{result['policy_domain']}._report._dmarc.{dest}"
        try:
            ok = any(is_dmarc(t) for t in resolver.txt(name))
        except TempError:
            continue
        except DnsLookupError:
            ok = False
        verified[dest] = ok
        if not ok:
            findings.append(Finding("dmarc", "error", "dmarc.external_unverified",
                                    f"Reports go to {dest}, but {dest} has not authorised this: reporters will not send them.",
                                    f'The owner of {dest} must publish TXT "v=DMARC1" at {name}.',
                                    {"destination": dest, "record_name": name}))
    result["external_destinations"] = verified
    return result, findings
