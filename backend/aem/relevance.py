"""Which intelligence on this computer concerns an organization, and why.

Tier 1 holds alerts: a CVE that fits the installed version, a domain or name of the organization in a security report, a
malicious package in all its versions. What only names a product, an unknown version or a word waits in a review list (tier 2). No AI, and no request to a provider.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple

import cti_db
import pocindex_mod
import ransomware_intel

from . import applicability, products
from .db import Conflict, NotFound, age_days, audit, connect, days_ago, loads, moment, new_id, now, organization, user_name

logger = logging.getLogger("mantis.aem")
MAX_ARTICLES = 5000
SOURCES = {"article": "CTI article", "kev": "CISA KEV", "ransomware": "Ransomware claim", "ransomware_trend": "Ransomware trend", "package": "Malicious package", "infrastructure": "C2 and tool exposure",
           "stealer": "Stealer log", "breach": "Breach report"}
LEAKS = ("stealer", "breach", "ransomware")  # shown under Leaks & Exposed Data, the others under Threat Intelligence
AREAS = {"leaks": LEAKS, "intel": tuple(s for s in SOURCES if s not in LEAKS)}
MAX_LEAKS = 2000
BREACH_DAYS = 7  # after this time the breach reports count as old
STATUSES = ("new", "confirmed", "dismissed", "escalated")
_INVENTORY = ("confirmed_affected", "version_match", "potentially_affected", "configuration_unknown", "version_unknown", "product_match", "insufficient_evidence")
_ALERT = ("confirmed_affected", "version_match", "potentially_affected", "configuration_unknown")
_INCIDENT = re.compile(r"breach|leak|hack|attack|ransom|extort|stolen|steal|\bs[oe]ll|\bsold\b|\bsale\b|exploit|malware|phish|compromis|victim|threat|vulnerab|outage|incident|intrusion|credential|expos|\bdump|botnet|espionage|fraud|defac|backdoor|trojan|\bapt\b|\bddos|\bcve-")
SECTORS = {
    "financial": "financial|finance|bank|banks|banking|insurance|insurer|fintech|credit union", "healthcare": "healthcare|health care|hospital|hospitals|medical|pharma|pharmaceutical", "government": "government|governmental|public sector|ministry|municipal|federal agency",
    "education": "education|university|universities|school|schools|academic", "energy": "energy|oil and gas|electricity|power grid|utilities|utility", "manufacturing": "manufacturing|manufacturer|manufacturers|industrial", "technology": "technology companies|software companies|it services|saas provider",
    "telecommunications": "telecom|telecoms|telecommunications|mobile operator", "retail": "retail|retailer|retailers|e-commerce|ecommerce", "transport": "transport|transportation|logistics|aviation|airline|airlines|shipping|maritime|railway",
    "legal": "law firm|law firms|legal services", "media": "media companies|broadcaster|publishing", "defense": "defense|defence|military|aerospace", "construction": "construction|real estate",
}


def _phrase(text: str) -> str:
    """Pattern for a name as whole words. Spaces, hyphens and underscores are the same."""
    words = [re.escape(w) for w in re.split(r"[\s_\-]+", text.strip().lower()) if w]
    return r"(?<![\w.-])" + r"[\s_\-]+".join(words) + r"(?![\w-]|\.\w)" if words else ""


class _Term:
    """A name as whole words. A plain test for its words comes first, because thousands of articles are read."""

    def __init__(self, *names: str, pattern: str = ""):
        found = [n for n in names if _phrase(n)]
        self.words = [[w for w in re.split(r"[\s_\-]+", n.strip().lower()) if w] for n in found]
        self.pattern = re.compile(pattern or "|".join(map(_phrase, found)))

    def search(self, text: str) -> bool:
        return self._possible(text) and bool(self.pattern.search(text))

    def count(self, text: str) -> int:
        return len(self.pattern.findall(text)) if self._possible(text) else 0

    def _possible(self, text: str) -> bool:
        return any(all(w in text for w in words) for words in self.words)


def sector_words(sector: str) -> str:
    text = sector.lower()
    hits = [words for name, words in SECTORS.items() if name in text or any(re.search(rf"\b{re.escape(w)}\b", text) for w in words.split("|"))]
    return "|".join(hits) or (re.escape(text) if text else "")


def _distinctive(name: str) -> bool:
    """A name that hardly means anything else: several words, or a longer single one that is no everyday word."""
    words = re.findall(r"\w+", name.lower())
    return len(words) >= 2 and len("".join(words)) >= 7 or (len(words) == 1 and len(words[0]) >= 7 and words[0] not in products.AMBIGUOUS and not name.islower())


class _Profile:
    """The words and records of one organization, prepared once for a run."""

    def __init__(self, org: Dict[str, Any], techs: List[Dict[str, Any]], rows: List[Dict[str, Any]]):
        names = [org["name"], *org["aliases"]]
        plain = lambda n: re.sub(r"\s*\([^)]*\)\s*$", "", n)
        self.names = {plain(n): _Term(plain(n)) for n in names if _phrase(plain(n)) and len(plain(n)) >= 3}
        self.vendors = {v: _Term(v) for v in org["vendors"] if len(v) >= 3}
        self.subsidiaries = {plain(n): _Term(plain(n)) for n in org["subsidiaries"] if _phrase(plain(n)) and len(plain(n)) >= 3 and plain(n) not in self.names}
        self.domains = {d: _Term(d, pattern=rf"(?<![\w-]){re.escape(d)}(?![\w-]|\.\w)") for d in org["domains"]}
        self.sector, self.org = re.compile(rf"\b(?:{sector_words(org['sector'])})\b") if org["sector"] else None, org
        places = [c for text in (org["country"], *org["regions"]) if text for c in {text, ransomware_intel.country_of(text)[1]} if c and len(c) > 2]
        self.places = re.compile("|".join(_phrase(p) for p in places)) if places else None
        self.country_codes = {code for text in (org["country"], *org["regions"]) if text and (code := ransomware_intel.country_of(text)[0])}
        self.interests = {i: _Term(i) for i in org["interests"] if len(i) >= 3}
        self.by_cve: Dict[str, List[Dict[str, Any]]] = {}
        for row in rows:
            self.by_cve.setdefault(row["cve"], []).append(row)
        self.products: Dict[str, Tuple[_Term | None, _Term | None, Dict[str, Any]]] = {}
        for tech in techs:
            if tech["ecosystem"] or tech["product_key"] in self.products:
                continue
            vendor, name = tech["product_key"].split(":", 1)
            words = re.sub(rf"^{re.escape(tech['vendor'].lower())}\s+", "", tech["product"].lower()) if tech["vendor"] else tech["product"].lower()
            full = _Term(f"{tech['vendor'] or vendor} {words}") if tech["vendor"] or vendor else None
            alone = None if words in products.AMBIGUOUS or len(words) < 4 else _Term(words)
            if alone or full:
                self.products[tech["product_key"]] = (alone, full, tech)


def _match(rule: str, text: str, tier: int, **refs: Any) -> Dict[str, Any]:
    return {"rule": rule, "text": text, "tier": tier, **{k: v for k, v in refs.items() if v}}


def _cve_matches(profile: _Profile, cves: List[str]) -> List[Dict[str, Any]]:
    out = []
    for cve in cves:
        for row in profile.by_cve.get(cve, ()):
            if row["state"] in _INVENTORY:
                where = row["asset"] or "the organization"
                out.append(_match("cve", f"{cve}: {row['product'] or 'reported by a check'} {row['version'] or ''} on {where} ({row['state'].replace('_', ' ')}, {row['origin'] or 'observed'}{', asset not approved yet' if row.get('approval') == 'pending' else ''})".replace("  ", " "), 1 if row["state"] in _ALERT and row.get("approval") != "pending" else 2,
                                  cve=cve, asset_id=row["asset_id"], technology_id=row["technology_id"], applicability_id=row["id"], evidence=row["evidence"]))
    return out


def match_article(profile: _Profile, title: str, body: str, cves: List[str]) -> List[Dict[str, Any]]:
    """Why an article concerns the organization. An empty list means that it does not."""
    head, text = title.lower(), f"{title}\n{body}".lower()
    found = _cve_matches(profile, cves)
    plain = text.replace("[.]", ".")
    about = lambda pattern: bool(pattern.search(head.replace("[.]", ".")) or any(_INCIDENT.search(plain[max(0, m.start() - 400):m.end() + 400]) for m in list(pattern.finditer(plain))[:20]) or _INCIDENT.search(head))
    for domain, pattern in profile.domains.items():
        if pattern.search(plain):
            alert = about(pattern.pattern)
            found.append(_match("domain", f"The article names {domain}." if alert else f"The article names {domain}, but nothing near it speaks of an incident.", 1 if alert else 2))
    for name, pattern in profile.names.items():
        if pattern.search(text):
            sure, alert = _distinctive(name), about(pattern.pattern)
            found.append(_match("name", f'The article contains "{name}", which can also mean something else.' if not sure else f"The article names {name}." if alert else f"The article names {name}, but nothing near it speaks of an incident.", 1 if sure and alert else 2))
    for name, pattern in profile.subsidiaries.items():
        if pattern.search(text):
            sure, alert = _distinctive(name), about(pattern.pattern)
            found.append(_match("subsidiary", f"The article names the subsidiary {name}." if sure and alert else f'The article contains "{name}", the name of a subsidiary, without a clear incident.', 1 if sure and alert else 2))
    for vendor, pattern in profile.vendors.items():
        if pattern.search(plain) and about(pattern.pattern):
            found.append(_match("vendor", f"The article names {vendor}, a vendor or partner of the organization. It does not say that the organization is affected.", 2))
    with_cve = {m.get("technology_id") for m in found}
    for alone, full, tech in profile.products.values():
        if tech["id"] in with_cve:
            continue
        label, common = f"{tech['vendor']} {tech['product']}".strip(), tech["product"].lower() in products.COMMON
        if (alone and alone.search(head)) or (full and full.search(head)) or (not common and ((full and full.search(text)) or (alone and alone.count(text) >= 2))):
            found.append(_match("product", f"The article names {label}, but no CVE of the inventory.", 2, technology_id=tech["id"], asset_id=tech["asset_id"], evidence=[tech["observation_id"]] if tech["observation_id"] else []))
    start = f"{head}\n{body[:2500].lower()}"
    if profile.sector and profile.places and profile.sector.search(start) and profile.places.search(start):
        found.append(_match("sector", f"The article names the sector and the region of the organization ({profile.org['sector']}, {profile.org['country'] or ', '.join(profile.org['regions'])}).", 2))
    for interest, pattern in profile.interests.items():
        if pattern.search(head):
            found.append(_match("interest", f'The title contains the interest "{interest}".', 2))
    return found


def _articles(days: int) -> Tuple[List[Dict[str, Any]], int]:
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    db = cti_db.connect()
    try:
        when = "COALESCE(NULLIF(published_at,''), fetched_at)"
        total = db.execute(f"SELECT COUNT(*) FROM articles WHERE duplicate_of=0 AND {when}>=?", (since,)).fetchone()[0]
        rows = [dict(r) for r in db.execute(f"SELECT id, title, url, content_text, excerpt, {when} AS at FROM articles WHERE duplicate_of=0 AND {when}>=? ORDER BY {when} DESC LIMIT ?", (since, MAX_ARTICLES))]
        cves: Dict[int, List[str]] = {}
        for at in range(0, len(rows), 500):
            ids = [r["id"] for r in rows[at:at + 500]]
            for r in db.execute(f"SELECT article_id, value FROM article_indicators WHERE type='cve' AND article_id IN ({','.join('?' * len(ids))})", ids):
                cves.setdefault(r["article_id"], []).append(r["value"].upper())
        for row in rows:
            row["cves"] = sorted(set(cves.get(row["id"], [])) | {c.upper() for c in re.findall(r"(?i)\bCVE-\d{4}-\d{4,7}\b", row["title"])})
        return rows, total
    finally:
        db.close()


def _named(profile: _Profile, name: str, key: Any, what: str) -> List[Dict[str, Any]]:
    """Whether a name in a list of victims is the organization, a subsidiary or a vendor. `key` gives a name without its legal form."""
    wanted = key(name)
    if not wanted:
        return []
    for own in profile.names:
        if key(own) == wanted and (_distinctive(own) or len(own) >= 5):
            return [_match("name", f"{what} is called {name}.", 1 if _distinctive(own) else 2)]
    for own in profile.subsidiaries:
        if key(own) == wanted:
            return [_match("subsidiary", f"{what} is called {name}, like the subsidiary {own}.", 1 if _distinctive(own) else 2)]
    return next(([_match("vendor", f"{what} is called {name}, like the vendor or partner {v}. This does not show that the organization is affected.", 2)] for v in profile.vendors if key(v) == wanted), [])


def _ransomware(profile: _Profile, claims: List[Dict[str, Any]], days: int) -> List[Dict[str, Any]]:
    since, items, trend = days_ago(days), [], []
    for claim in claims:
        when = claim.get("reported_at") or ""
        if when < since[:10]:
            continue
        domain, why = str(claim.get("domain") or "").lower(), []
        if own := next((d for d in profile.org["domains"] if domain == d or domain.endswith("." + d)), ""):
            why.append(_match("domain", f"The claimed victim has the domain {own}.", 1))
        why += _named(profile, claim["name"], ransomware_intel._name_key, "The claimed victim")
        if why:
            ref = claim.get("id") or f"{claim['group']}|{claim['name']}|{when[:10]}"
            items.append({"source": "ransomware", "ref": str(ref), "title": f"{claim['group']} claims {claim['name']}", "url": "", "at": when, "matches": why})
        elif profile.sector and claim.get("country_code") in profile.country_codes and profile.sector.search(str(claim.get("sector") or "").lower()):
            trend.append(claim)
    if trend:
        groups = sorted({str(c["group"]) for c in trend})
        items.append({"source": "ransomware_trend", "ref": max(c["reported_at"] for c in trend)[:7], "title": f"{len(trend)} ransomware claim{'s' if len(trend) != 1 else ''} against the same sector and country in {days} days", "url": "",
                      "at": max(c["reported_at"] for c in trend), "matches": [_match("sector", f"Groups: {', '.join(groups[:8])}.", 2)]})
    return items


def _packages(techs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    own: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for tech in techs:
        if tech["ecosystem"]:  # the same package on two assets is two records
            own.setdefault((tech["ecosystem"], tech["product"].lower()), []).append(tech)
    items = []
    for package in pocindex_mod.stored_malicious_packages() if own else ():
        for tech in own.get((package["ecosystem"].split(":")[0].lower(), package["name"].lower()), ()):
            text = f"{tech['product']} {tech['version']} is in the inventory. ".replace("  ", " ") + ("The advisory covers all versions." if package["all_versions"] else "The advisory covers only some versions. Compare the installed one.")
            items.append({"source": "package", "ref": f"{package['id']}|{tech['id']}", "title": f"Malicious package {package['name']} ({package['ecosystem']})", "url": f"https://osv.dev/vulnerability/{package['id']}", "at": package["published"],
                          "matches": [_match("package", text, 1 if package["all_versions"] and tech.get("approval") != "pending" else 2, technology_id=tech["id"], asset_id=tech["asset_id"], evidence=[tech["observation_id"]] if tech["observation_id"] else [])]})
    return items


def _stealer(profile: _Profile) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """References to records of Credential Stealer Intelligence. No account, password or device leaves that module."""
    import credential_stealer
    found = credential_stealer.organization_references(profile.org["domains"], MAX_LEAKS)
    items = []
    for row in found["items"]:
        host, own = row["host"], row["account_domain"]
        why = [_match("account", f"The account has an address at {own}.", 1)] if own else []
        if host:
            why.append(_match("login", f"The login belongs to {host}. " + ("" if own else "Whether the account is one of an employee, a customer or somebody else is not known."), 1 if own else 2, host=host))
        place = f"Login for {host}" if host else f"Account at {own}"
        items.append({"source": "stealer", "ref": str(row["id"]), "title": f"{place} in a stealer log ({row['stealer_family'] or 'unknown family'})", "url": "", "at": moment(row["last_seen"]) or row["last_seen"], "matches": why})
    return items, {"records": found["records"], "more": found["more"]}


def _breaches(profile: _Profile) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Reports that Breach Monitoring holds: the kept list of Have I Been Pwned, and news that was loaded since MANTIS started."""
    import breach_watcher
    stored, items = breach_watcher.stored_reports(), {}
    reference = lambda row: str(row.get("hibp_name") or row.get("url") or row.get("title"))[:300]
    rows = [*stored["items"], *({"title": f"{b.get('Title') or b.get('Name')} breach", "organization": b.get("Title") or b.get("Name"), "domain": str(b.get("Domain") or "").lower(), "hibp_name": b.get("Name"), "source": breach_watcher.HIBP_FEED,
                                 "published": b.get("BreachDate") or b.get("AddedDate"), "url": f"https://haveibeenpwned.com/Breach/{b.get('Name')}", "verification": breach_watcher.CONFIRMED if b.get("IsVerified") else breach_watcher.UNVERIFIED} for b in stored["breaches"])]
    for row in rows:
        domain, why = str(row.get("domain") or ""), []
        if own := next((d for d in profile.org["domains"] if domain and (domain == d or domain.endswith("." + d))), ""):
            why.append(_match("domain", f"The breached site has the domain {own}.", 1))
        why += _named(profile, str(row.get("organization") or ""), breach_watcher._organization_key, "The organization in the report")
        if not why:
            continue
        checked = row.get("verification") == breach_watcher.CONFIRMED
        for match in why:
            match["text"] += f" The report is {'confirmed' if checked else 'not confirmed'}."
            if not checked and match["rule"] != "domain":
                match["tier"] = 2
        ref = reference(row)
        items.setdefault(ref, {"source": "breach", "ref": ref, "title": str(row.get("title") or "Breach report"), "url": str(row.get("url") or ""), "at": moment(breach_watcher._iso_date(row.get("published"))) or str(row.get("published") or "")[:10], "matches": why})
    return list(items.values()), {"state": _breach_state(stored["parts"], len(items)), "refs": {reference(row) for row in rows}}


def _breach_state(parts: Dict[str, Dict[str, Any]], found: int) -> Dict[str, Any]:
    """Not loaded, unavailable, stale, and compared without a match are four different answers, and the two parts can differ."""
    labels, texts, times = {"catalog": "Have I Been Pwned", "news": "Breach news"}, [], []
    for name, part in parts.items():
        if part["state"] == "loaded":
            at = datetime.fromtimestamp(part["loaded_at"], timezone.utc).isoformat(timespec="seconds")
            times.append(at)
            texts.append(f"{labels[name]}: {part['records']:,} {'record' if part['records'] == 1 else 'records'}, loaded {at[:10]}{', which is old' if age_days(at) > BREACH_DAYS else ''}.")
        elif part["state"] == "unavailable":
            texts.append(f"{labels[name]}: could not be reached or read.")
        else:
            texts.append(f"{labels[name]}: not loaded" + (" since MANTIS started. It is not kept, because its terms do not clearly allow it." if name == "news" else " yet."))
    states = {part["state"] for part in parts.values()}
    state = ("stale" if age_days(min(times)) > BREACH_DAYS else "current") if times else "unavailable" if "unavailable" in states else "not_loaded"
    if times:
        texts.append(f"{found:,} {'record matches' if found == 1 else 'records match'} this profile." if found else "No record matches this profile.")
    return _source_state(state, " ".join(texts), sum(p["records"] for p in parts.values()), min(times, default=""), can_load=states != {"loaded"} or state == "stale")


def _infrastructure(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Own hosts that a saved search for C2 servers and attack tools returned."""
    import exposure_monitor
    known, items = exposure_monitor.known_hosts(), []
    for asset in assets:
        if (asset["type"], asset["value"]) not in known:
            continue
        found = exposure_monitor.lookup(asset["value"], asset["type"])["matches"]
        if not found:
            continue
        names, own = sorted({m["name"] for m in found}), asset["ownership"] in ("owned", "subsidiary") and asset["approval"] == "approved" and not asset["shared_network"]
        items.append({"source": "infrastructure", "ref": f"{asset['type']}|{asset['value']}", "title": f"{asset['value']} was found by a search for {', '.join(names[:3])}", "url": "", "at": moment(max(m["last_checked"] for m in found)) or now(),
                      "matches": [_match("asset", f"The asset {asset['value']} is in saved search results for {', '.join(names[:6])}. A result is a lead and does not show that the host is malicious or compromised.", 1 if own else 2, asset_id=asset["id"])]})
    return items


def _source_state(state: str, text: str = "", records: int | None = None, updated_at: str = "", **more: Any) -> Dict[str, Any]:
    """current, stale, empty (nothing stored yet), not_loaded (the source has records, but nobody loaded them) or unavailable (could not be read)."""
    return {"state": state, "text": text, "records": records, "updated_at": updated_at, **more}


def run(org_id: int, user: Dict[str, Any], days: int = 30) -> Dict[str, Any]:
    """Compares the profile with what the other modules have stored. A source that cannot be read changes nothing in the list."""
    days, problems, sources = max(1, min(int(days), 365)), [], {}

    def read(name: str, label: str, call: Any, nothing: Any) -> Any:
        try:
            return call()
        except Exception as exc:  # a new installation has no tables, and one broken source must not stop the others
            logger.warning("%s could not be read for Exposure Management (%s)", label, type(exc).__name__)
            sources[name] = _source_state("unavailable", f"{label} could not be read.")
            problems.append(f"{label} could not be read ({type(exc).__name__}).")
            return nothing

    articles, total = read("article", "CTI Articles", lambda: _articles(days), ([], 0))
    if "article" not in sources:
        newest = read("article", "CTI Articles", _article_state, {"articles": 0, "fetched_at": ""})
        sources.setdefault("article", _source_state("empty" if not newest["articles"] else "stale" if age_days(newest["fetched_at"]) > 2 else "current", "Open CTI Articles and collect the feeds." if not newest["articles"] else "", newest["articles"], newest["fetched_at"], compared=len(articles), left_out=max(0, total - len(articles))))
    done = applicability.evaluate(org_id, user, {c for a in articles for c in a["cves"]})
    with connect() as db:
        org = organization(db, org_id, user)
        techs = [dict(r) for r in db.execute("SELECT t.*, COALESCE(a.approval,'approved') AS approval FROM aem_technologies t LEFT JOIN aem_assets a ON a.id=t.asset_id WHERE t.org_id=? AND t.superseded=0 AND COALESCE(a.approval,'approved')<>'excluded' ORDER BY t.origin", (org_id,))]
        rows = [loads(r, "evidence") for r in db.execute("""SELECT p.id, p.cve, COALESCE(NULLIF(p.override_state,''), p.state) AS state, p.asset_id, p.technology_id, p.evidence, a.value AS asset, a.approval, a.ownership, t.product, t.version, t.origin
            FROM aem_applicability p LEFT JOIN aem_assets a ON a.id=p.asset_id LEFT JOIN aem_technologies t ON t.id=p.technology_id WHERE p.org_id=? AND COALESCE(a.approval,'')<>'excluded'""", (org_id,))]
        hosts = [dict(r) for r in db.execute("SELECT id, type, value, approval, ownership, shared_network FROM aem_assets WHERE org_id=? AND approval<>'excluded' AND type IN ('ip','domain')", (org_id,))]
    profile, items = _Profile(org, techs, rows), []
    for article in articles:
        if why := match_article(profile, article["title"], article["content_text"] or article["excerpt"], article["cves"]):
            items.append({"source": "article", "ref": str(article["id"]), "title": article["title"], "url": article["url"], "at": article["at"], "matches": why})
    if done["ready"]:
        since = days_ago(days)[:10]
        for cve in profile.by_cve:
            intel = applicability.intelligence(cve)
            if intel.get("kev") and intel["kev_added"][:10] >= since and (why := _cve_matches(profile, [cve])):
                items.append({"source": "kev", "ref": cve, "title": f"{cve} is exploited: {intel['title'] or 'added to CISA KEV'}", "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "at": intel["kev_added"], "matches": why})
        sources["kev"] = _source_state("current", "", len(pocindex_mod.state.get("dataset") or []), str((pocindex_mod.state.get("meta") or {}).get("generated_at") or "") if isinstance(pocindex_mod.state.get("meta"), dict) else "")
    else:
        sources["kev"] = _source_state("empty", "Vulnerability Intelligence is still being read or has no data yet. Refresh the analysis later.")
        problems.append("Vulnerability Intel is still being read or has no data yet. Run this again later.")
    claims = read("ransomware", "Ransomware claims", ransomware_intel.stored_claims, None)
    if claims:
        items += _ransomware(profile, claims, days)
        latest = max(str(c.get("reported_at") or "") for c in claims)
        sources["ransomware"] = _source_state("stale" if age_days(latest) > 7 else "current", "", len(claims), latest)
    elif claims is not None:
        sources["ransomware"] = _source_state("empty", "Open Ransomware Intelligence once to load claims.")
        problems.append("No ransomware claims are stored yet. Open Ransomware Intelligence once.")
    if "ransomware" in sources:
        sources["ransomware_trend"] = sources["ransomware"]
    packages = read("package", "Malicious packages", lambda: _packages(techs), [])
    items += packages
    with_packages = sum(bool(t["ecosystem"]) for t in techs)
    sources.setdefault("package", _source_state("current" if with_packages else "not_needed", "" if with_packages else "The inventory holds no packages. Import a CycloneDX SBOM to compare them.", with_packages))
    items += read("infrastructure", "C2 and tool exposure", lambda: _infrastructure(hosts), [])
    sources.setdefault("infrastructure", _source_state("current", f"{len(hosts):,} hosts compared", len(hosts)) if hosts else _source_state("not_needed", "The inventory holds no domain or IP address.", 0))
    if org["domains"]:
        leaks, info = read("stealer", "Credential Stealer Intelligence", lambda: _stealer(profile), ([], {}))
        items += leaks
        if "stealer" not in sources:
            sources["stealer"] = _source_state("current" if info["records"] else "empty", f"Only the newest {MAX_LEAKS:,} records are listed." if info["more"] else "" if info["records"] else "No stealer log was imported yet.", info["records"], incomplete=info["more"])
    else:
        sources["stealer"] = _source_state("not_needed", "Add a domain to the profile to look for stolen accounts.")
    reports, info = read("breach", "Breach Monitoring", lambda: _breaches(profile), ([], {}))
    items += reports
    if "breach" not in sources:
        sources["breach"] = info["state"]
    foreign = {r["asset_id"] for r in rows if r["ownership"] == "third_party"}
    for item in items:  # an alert needs something of the organization itself
        for match in item["matches"]:
            if match.get("asset_id") in foreign and match["tier"] == 1:
                match.update(tier=2, text=match["text"] + " The asset belongs to a third party.")
    stamp, counts = now(), {"new": 0, "updated": 0, "tier1": 0, "tier2": 0}
    with connect(write=True) as db:
        organization(db, org_id, user)
        for item in items:
            item["matches"].sort(key=lambda m: m["tier"])
            tier, matches = item["matches"][0]["tier"], json.dumps(item["matches"][:40])
            counts[f"tier{tier}"] += 1
            old = db.execute("SELECT * FROM aem_relevance WHERE org_id=? AND source=? AND ref=?", (org_id, item["source"], item["ref"])).fetchone()
            if not old:
                db.execute("INSERT INTO aem_relevance(id, org_id, source, ref, title, url, published_at, tier, matches, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (new_id(db, "aem_relevance"), org_id, item["source"], item["ref"], item["title"][:500], item["url"], item["at"], tier, matches, stamp, stamp))
                counts["new"] += 1
            elif old["matches"] != matches or old["title"] != item["title"][:500] or old["published_at"] != item["at"]:
                # A reviewed item keeps its decision. A stronger match is marked, so that nobody misses it.
                db.execute("UPDATE aem_relevance SET title=?, tier=?, matches=?, published_at=?, changed=MAX(changed, ?), updated_at=? WHERE id=?", (item["title"][:500], tier, matches, item["at"], int(old["status"] != "new" and tier < old["tier"]), stamp, old["id"]))
                counts["updated"] += 1
        # What no longer matches leaves the list only when nobody worked on it and its source was read completely.
        current = {(i["source"], i["ref"]) for i in items}
        whole = {name for name, state in sources.items() if state["state"] in ("current", "stale") and not state.get("incomplete")}
        for row in db.execute("SELECT id, source, ref, published_at FROM aem_relevance WHERE org_id=? AND status='new'", (org_id,)).fetchall():
            timeless = row["source"] in ("stealer", "breach", "infrastructure", "package")
            if row["source"] == "breach" and row["ref"] not in info.get("refs", ()):
                continue  # this report is not loaded now, which says nothing about the match
            if (row["source"], row["ref"]) not in current and row["source"] in whole and (timeless or row["published_at"] >= days_ago(days)):
                db.execute("DELETE FROM aem_relevance WHERE id=?", (row["id"],))
        result = {**counts, "days": days, "articles": len(articles), "articles_skipped": max(0, total - len(articles)), "problems": problems, "applicability": done, "sources": sources}
        db.execute("UPDATE aem_organizations SET correlated_at=?, run_json=? WHERE id=?", (stamp, json.dumps(result), org_id))
        audit(db, org_id, user, "correlated", "relevance", None, **counts)
    snapshot(org_id, user)
    return result


def _article_state() -> Dict[str, Any]:
    db = cti_db.connect()
    try:
        return cti_db.collection_state(db)
    finally:
        db.close()


# ---- Reading and decisions ----
_VIEWS = {"open": "(status='new' OR changed=1)", "tier1": "tier=1 AND (status='new' OR changed=1)", "tier2": "tier=2 AND (status='new' OR changed=1)", "reviewed": "status<>'new' AND changed=0", "confirmed": "status IN ('confirmed','escalated')"}


def items(org_id: int, user: Dict[str, Any], view: str = "tier1", q: str = "", limit: int = 50, offset: int = 0, area: str = "", source: str = "") -> Dict[str, Any]:
    if view not in _VIEWS or (area and area not in AREAS) or (source and source not in SOURCES):
        raise ValueError("Choose a valid list, area and source.")
    marks = json.dumps(AREAS[area] if area else list(SOURCES))
    inside = "org_id=? AND source IN (SELECT value FROM json_each(?))"
    with connect() as db:
        organization(db, org_id, user)
        like = "%" + re.sub(r"([%_^])", r"^\1", q.strip()) + "%"
        where, args = f"{inside} AND {_VIEWS[view]} AND (title LIKE ? ESCAPE '^' OR matches LIKE ? ESCAPE '^') AND (?='' OR source=?)", (org_id, marks, like, like, source, source)
        rows = [loads(r, "matches", "cases") for r in db.execute(f"SELECT * FROM aem_relevance WHERE {where} ORDER BY tier, published_at DESC, id DESC LIMIT ? OFFSET ?", (*args, limit, offset))]
        run_json = json.loads(db.execute("SELECT run_json FROM aem_organizations WHERE id=?", (org_id,)).fetchone()[0])
        return {"items": rows, "total": db.execute(f"SELECT COUNT(*) FROM aem_relevance WHERE {where}", args).fetchone()[0],
                "counts": {name: db.execute(f"SELECT COUNT(*) FROM aem_relevance WHERE {inside} AND {clause}", (org_id, marks)).fetchone()[0] for name, clause in _VIEWS.items()},
                "by_source": {r[0]: r[1] for r in db.execute(f"SELECT source, COUNT(*) FROM aem_relevance WHERE {inside} AND {_VIEWS[view]} GROUP BY 1", (org_id, marks))},
                "sources": {k: v for k, v in (run_json.get("sources") or {}).items() if not area or k in AREAS[area]}}


def _item(db, org_id: int, item_id: int) -> Dict[str, Any]:
    row = db.execute("SELECT * FROM aem_relevance WHERE id=? AND org_id=?", (item_id, org_id)).fetchone()
    if not row:
        raise NotFound("This item does not exist.")
    return loads(row, "matches", "cases")


def assessment(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """The item with answers to who, what, when, where, why and what next. Every answer comes from stored records."""
    with connect() as db:
        organization(db, org_id, user)
        item = _item(db, org_id, item_id)
        ids = lambda field: sorted({m[field] for m in item["matches"] if m.get(field)})
        pick = lambda table, values: {r["id"]: dict(r) for r in db.execute(f"SELECT * FROM {table} WHERE org_id=? AND id IN ({','.join('?' * len(values))})", (org_id, *values))}
        assets, techs, rows = pick("aem_assets", ids("asset_id")), pick("aem_technologies", ids("technology_id")), pick("aem_applicability", ids("applicability_id"))
        evidence = pick("aem_observations", sorted({e for m in item["matches"] for e in m.get("evidence", [])}))
        for host in {m["host"] for m in item["matches"] if m.get("host")}:
            assets.update({r["id"]: dict(r) for r in db.execute("SELECT * FROM aem_assets WHERE org_id=? AND type='domain' AND value=? AND approval<>'excluded'", (org_id, host))})
    cves = sorted({m["cve"] for m in item["matches"] if m.get("cve")})
    intel = {c: applicability.intelligence(c) for c in cves}
    what = [item["title"]] + [f"{c}: {i['summary'][:300]}" for c, i in intel.items() if i.get("summary")][:3]
    confirmed, unknown, actions = [], [], []
    for row in rows.values():
        state, label = row["override_state"] or row["state"], f"{row['cve']} on {(assets.get(row['asset_id']) or {}).get('value') or 'the organization'}"
        why = f"{row['override_by']} decided: {row['override_note']}" if row["override_state"] else " ".join(json.loads(row["basis"]))
        (confirmed if row["override_state"] or state in ("confirmed_affected", "not_applicable", "remediated") else unknown).append(f"{label}: {why}")
        if state in ("confirmed_affected", "version_match"):
            actions.append(f"Update or protect {label}.")
        elif state == "version_unknown":
            actions.append(f"Find out which version runs for {label}.")
        elif state == "product_match":
            actions.append(f"Load the affected versions of {row['cve']} and compare them.")
        elif state in ("potentially_affected", "configuration_unknown", "insufficient_evidence"):
            actions.append(f"Check {label}: {why}")
    for cve, data in intel.items():
        if data.get("kev"):
            confirmed.append(f"CISA lists {cve} as exploited since {data['kev_added'] or 'an unknown date'}.")
        if data.get("kev_action"):
            actions.insert(0, data["kev_action"])
    if item["source"] == "stealer":
        item["record"] = _stealer_record(item["ref"])
        unknown.append("Nobody tested whether the password still works, and MANTIS does not test it.")
        actions += ["Reset the password and end the open sessions of this account.", "Look for an infected computer. A stealer copies every password and cookie of a browser."] if item["matches"][0]["tier"] == 1 else ["Find out whose account this is before you act."]
    if item["source"] == "breach":
        unknown.append("The report does not show which accounts of the organization are part of it.")
        actions.append("Read the report and check which data and accounts are concerned.")
    if item["source"] == "infrastructure":
        unknown.append("The search result is a lead. It does not show who runs the service.")
        actions.append("Check which service answers on this host, and compare it with the change records.")
    if any(m["rule"] == "vendor" for m in item["matches"]):
        unknown.append("Only a vendor or partner is named. Whether the organization is affected is not known.")
        actions.append("Ask the vendor whether data or access of the organization is concerned.")
    if item["source"] == "ransomware":
        unknown.append("The claim comes from the ransomware group. Nobody has confirmed it.")
        actions.append("Check the claim with the incident response team before you share it.")
    if item["source"] == "package":
        actions.append("Find the systems that installed this package, remove it and replace the secrets they could read.")
    if not rows and item["source"] in ("article", "ransomware_trend"):
        unknown.append("No CVE of the inventory is named, so nothing shows that the organization is affected.")
        actions.append("Read the source and decide whether it concerns the organization.")
    item["assessment"] = {
        "what": what, "who": [f"{a['value']} ({a['origin']}, {a['criticality']}, {a['exposure']})" for a in assets.values()] or ["No asset is named."],
        "technologies": [f"{t['vendor']} {t['product']} {t['version'] or '(version unknown)'} ({t['origin']}, {t['source']})".strip() for t in techs.values()], "when": item["published_at"],
        "why": [m["text"] for m in item["matches"]], "confirmed": list(dict.fromkeys(confirmed)), "unknown": list(dict.fromkeys(unknown)), "actions": list(dict.fromkeys(actions))[:12],
        "evidence": [{"id": e["id"], "source": e["source"], "summary": e["summary"], "observed_at": e["observed_at"]} for e in evidence.values()],
    }
    return item


def _stealer_record(ref: str) -> Dict[str, Any] | None:
    """The masked record as Credential Stealer Intelligence shows it now. None when it was deleted there."""
    import credential_stealer
    row = credential_stealer.get_credential(int(ref))
    return {k: row.get(k) for k in ("id", "domain", "username", "email", "stealer_family", "source_name", "first_seen", "last_seen", "sightings", "victim_country")} if row else None


def decide_many(org_id: int, item_ids: List[int], status: str, note: str, user: Dict[str, Any]) -> int:
    for item_id in dict.fromkeys(item_ids):
        decide(org_id, item_id, status, note, user, answer=False)
    return len(set(item_ids))


def decide(org_id: int, item_id: int, status: str, note: str, user: Dict[str, Any], answer: bool = True) -> Dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"Choose {', '.join(STATUSES)}.")
    with connect(write=True) as db:
        organization(db, org_id, user)
        before = _item(db, org_id, item_id)["status"]
        reviewed = status != "new"
        db.execute("UPDATE aem_relevance SET status=?, note=?, reviewed_by=?, reviewed_at=?, changed=0, updated_at=? WHERE id=?", (status, note.strip()[:2000], user_name(user) if reviewed else "", now() if reviewed else "", now(), item_id))
        audit(db, org_id, user, status if reviewed else "reopened", "relevance", item_id, before=before)
    return assessment(org_id, item_id, user) if answer else {}


def to_finding(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """One finding for each affected asset and CVE, or one for the item when it names neither."""
    from . import findings
    with connect(write=True) as db:
        organization(db, org_id, user)
        item = _item(db, org_id, item_id)
        if item["finding_id"]:
            raise Conflict("This item already has a finding.")
        if item["source"] in ("stealer", "breach"):
            return _leak_finding(db, org_id, item, user)
        targets, created = [(m.get("asset_id"), m["cve"], (m.get("evidence") or [None])[-1]) for m in item["matches"] if m.get("cve")], []
        for asset_id, cve, evidence in dict.fromkeys(targets) or [(next((m["asset_id"] for m in item["matches"] if m.get("asset_id")), None), "", None)]:
            intel = applicability.intelligence(cve) if cve else {}
            severity = intel.get("severity") if intel.get("severity") in findings.SEVERITIES else "high" if item["tier"] == 1 else "medium"
            finding_id, _ = findings.record(db, org_id, asset_id, "threat relevance", f"{item['source']}|{item['ref']}|{asset_id}|{cve}", evidence, now(), category="vulnerability" if cve else "threat_relevance", cve=cve, severity=severity,
                                            title=(f"{cve}: {intel['title']}" if intel.get("title") else cve) if cve else item["title"], action=intel.get("kev_action") or "")
            created.append(finding_id)
        db.execute("UPDATE aem_relevance SET finding_id=?, status='confirmed', changed=0, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=?", (created[0], user_name(user), now(), now(), item_id))
        audit(db, org_id, user, "created findings", "relevance", item_id, findings=created)
    return {"finding_ids": created}


def _leak_finding(db, org_id: int, item: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    """Stolen logins of one site, or accounts of one domain, are one finding, so that a hundred records do not become a hundred tasks."""
    from . import findings, inventory
    asset_id, seen = None, min(moment(item["published_at"]) or now(), now())
    if item["source"] == "stealer":
        import credential_stealer
        if not credential_stealer.get_credential(int(item["ref"])):
            raise Conflict("The record was deleted in Credential Stealer Intelligence.")
        host = next((m["host"] for m in item["matches"] if m.get("host")), "")
        place = host or next((d for d in organization(db, org_id, user)["domains"] if any(d in m["text"] for m in item["matches"])), "")
        row = db.execute("SELECT id FROM aem_assets WHERE org_id=? AND type='domain' AND value=? AND approval<>'excluded'", (org_id, place)).fetchone()
        asset_id, category, title = row and row["id"], "credential_exposure", f"Stolen logins for {host}" if host else f"Stolen accounts of {place}"
        action = "Reset the passwords, end open sessions, require a second factor and look for infected computers."
        key, severity = f"stealer|{place}", "high" if item["tier"] == 1 else "medium"
    else:
        category, title, action, key, severity = "data_breach", item["title"], "Check which data and accounts are concerned.", f"breach|{item['ref']}", "high" if item["tier"] == 1 else "medium"
    note = inventory.observe(db, org_id, asset_id, SOURCES[item["source"]], "leak", item["title"], seen, {"reference": f"{item['source']}:{item['ref']}"})
    finding_id, what = findings.record(db, org_id, asset_id, SOURCES[item["source"]], key, note, seen, category=category, title=title, severity=severity, action=action)
    db.execute("UPDATE aem_relevance SET finding_id=?, status='confirmed', changed=0, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=?", (finding_id, user_name(user), now(), now(), item["id"]))
    audit(db, org_id, user, "created findings" if what == "new" else "added to finding", "relevance", item["id"], findings=[finding_id])
    return {"finding_ids": [finding_id]}


# ---- Case Manager ----
_KINDS = {"article": "article", "kev": "vulnerability", "ransomware": "ransomware_claim"}


def case_evidence(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """The reviewed item as evidence. A stolen login becomes a reference with its masked place, never its account."""
    item = assessment(org_id, item_id, user)
    if item["status"] not in ("confirmed", "escalated"):
        raise Conflict("Confirm this item before you add it to a case.")
    with connect() as db:
        name = organization(db, org_id, user)["name"]
    snapshot = {"organization": name, "source": SOURCES[item["source"]], "level": "Alert" if item["tier"] == 1 else "Possible match", "why_relevant": [m["text"] for m in item["matches"][:10]], "not_known": item["assessment"]["unknown"][:5], "review_note": item["note"], "reviewed_by": item["reviewed_by"]}
    return {"kind": "observation", "title": item["title"][:300], "source": "Exposure Management", "record_id": f"aem:relevance:{org_id}:{item_id}", "url": item["url"], "published_at": item["published_at"], "collected_at": item["created_at"], "verified": False, "note": "", "ttps": [],
            "snapshot": {k: v for k, v in snapshot.items() if v not in ("", [])}}


def note_case(org_id: int, item_id: int, case_id: int, case_name: str, user: Dict[str, Any]) -> None:
    from .findings import link_case
    with connect(write=True) as db:
        organization(db, org_id, user)
        _item(db, org_id, item_id)
        if link_case(db, "aem_relevance", item_id, case_id, case_name):
            audit(db, org_id, user, "added to case", "relevance", item_id)


def threat_context(org_id: int, user: Dict[str, Any], limit: int = 30) -> Dict[str, Any]:
    """Groups that the knowledge base describes as active against the country, first those that also name the sector. Background, not an alert."""
    import country_landscape
    with connect() as db:
        org = organization(db, org_id, user)
    code, country, _ = ransomware_intel.country_of(org["country"])
    if not code:
        return {"items": [], "total": 0, "state": "not_needed", "text": "Add the country to the profile to see groups that are known to target it."}
    found, _, coverage = country_landscape._read_threat_actors_kb(code)
    if coverage.get("status") in ("unavailable", "not_synced"):
        return {"items": [], "total": 0, "state": "unavailable" if coverage["status"] == "unavailable" else "empty", "text": "Threat Actors has no records on this computer yet."}
    sector = re.compile(rf"\b(?:{sector_words(org['sector'])})\b") if org["sector"] else None
    rows: Dict[str, Dict[str, Any]] = {}
    for r in found:
        if r["geo_role"] == "campaign_targeting":
            named = f"{r.get('industry') or ''} {r.get('raw_industry') or ''}".lower()
            rows.setdefault(r["title"], {"name": r["title"], "source": r["source_label"], "url": r.get("url") or "", "summary": r.get("summary") or "", "sectors": r.get("raw_industry") or "", "sector_match": bool(sector and sector.search(named))})
    ordered = sorted(rows.values(), key=lambda r: (not r["sector_match"], r["name"].lower()))
    return {"items": ordered[:limit], "total": len(ordered), "state": "current", "country": country, "sector": org["sector"], "text": ""}


# ---- Dashboard ----
def _figures(org_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    from . import findings, inventory
    found, assets = findings.findings(org_id, user, limit=8), inventory.assets(org_id, user, limit=1)
    rows, leaks, intel = applicability.rows(org_id, user, limit=1), items(org_id, user, "open", area="leaks", limit=5), items(org_id, user, "tier1", area="intel", limit=5)
    states = rows["counts"]
    exposure = findings.findings(org_id, user, group="exposure", limit=1)["counts"]
    figures = {"assets": assets["counts"]["tracked"], "internet": assets["counts"]["internet"], "open_findings": found["counts"]["open"], "confirmed": found["counts"]["confirmed"], "severe": found["counts"]["severe"], "resolved": found["counts"]["resolved"],
               "affected": states["affected"], "leaks": leaks["counts"]["open"] + exposure["open"], "alerts": intel["counts"]["tier1"]}
    return {"figures": figures, "found": found, "assets": assets["counts"], "states": states, "leaks": leaks, "intel": intel, "exposure": exposure, "exploited": rows["exploited"]}


def snapshot(org_id: int, user: Dict[str, Any]) -> None:
    """Keeps the figures of today, so that the dashboard can say what changed."""
    counts = json.dumps(_figures(org_id, user)["figures"])
    with connect(write=True) as db:
        organization(db, org_id, user)
        db.execute("INSERT INTO aem_snapshots VALUES(?,?,?) ON CONFLICT DO UPDATE SET counts=excluded.counts", (org_id, now()[:10], counts))


def _recent(db, org_id: int, days: int = 14) -> List[Dict[str, Any]]:
    """What changed lately: new, reopened and resolved findings, reports that stopped, and assets that were seen for the first time."""
    out = []
    for r in db.execute("""SELECT h.changed_at AS at, h.field, h.new_value, h.old_value, h.username, f.id, f.title, a.value AS asset FROM aem_finding_history h JOIN aem_findings f ON f.id=h.finding_id LEFT JOIN aem_assets a ON a.id=f.asset_id
            WHERE f.org_id=? AND h.changed_at>=? AND h.field IN ('status','observation') AND COALESCE(a.approval,'')<>'excluded' ORDER BY h.id DESC LIMIT 200""", (org_id, days_ago(days))):
        what = "not_seen" if r["field"] == "observation" else "reopened" if (r["old_value"], r["new_value"]) == ("resolved", "needs_validation") else r["new_value"]
        out.append({"at": r["at"], "kind": "finding", "what": what, "id": r["id"], "title": r["title"], "asset": r["asset"] or "", "by": r["username"]})
    for r in db.execute("SELECT MIN(o.recorded_at) AS at, a.id, a.value, a.type, a.discovered_by, a.approval FROM aem_assets a JOIN aem_observations o ON o.asset_id=a.id WHERE a.org_id=? AND a.approval<>'excluded' AND a.type<>'certificate' GROUP BY a.id HAVING at>=? ORDER BY at DESC LIMIT 100", (org_id, days_ago(days))):
        out.append({"at": r["at"], "kind": "asset", "what": "asset", "id": r["id"], "title": r["value"], "asset": "", "by": r["discovered_by"]})
    return sorted(out, key=lambda r: r["at"], reverse=True)[:12]


def _state_of(stamp: str, days: int) -> str:
    return "not_performed" if not stamp else "stale" if age_days(stamp) > days else "current"


def _data_state(org: Dict[str, Any], counts: Dict[str, Any], imports: Dict[str, Any], assessed_at: str) -> List[Dict[str, Any]]:
    """What the figures rest on. An empty list means "nothing found" only where the state here is current."""
    last, sources = org["run_json"] or {}, (org["run_json"] or {}).get("sources") or {}
    rows = [{"key": "inventory", "label": "Asset inventory", "state": "current" if counts["all"] else "no_data", "updated_at": "", "text": f"{counts['tracked']} tracked, {counts['pending']} to review" if counts["all"] else "Add or import assets.", "go": "assets"},
            {"key": "assessments", "label": "Assessments", "state": _state_of(assessed_at, 30), "updated_at": assessed_at, "text": f"{counts['assessed']} of {counts['assessable']} hosts and web applications were assessed in the last 30 days" if imports["complete"] else "Import an assessment result to learn what is exposed.", "go": "scanner"},
            {"key": "applicability", "label": "Vulnerability comparison", "state": "no_data" if last.get("applicability") and not (last["applicability"].get("ready") and last["applicability"]["technologies"]) else _state_of(org["evaluated_at"], 7), "updated_at": org["evaluated_at"], "text": ("Vulnerability Intel is still being read or has no data." if not last["applicability"].get("ready") else f"{last['applicability']['technologies']} technologies compared" if last["applicability"]["technologies"] else "The inventory holds no software.") if last.get("applicability") else "Select Refresh Analysis.", "go": "vulnerabilities"}]
    for key, label, go in (("article", "CTI articles", "intel"), ("ransomware", "Ransomware claims", "leaks"), ("stealer", "Stealer logs", "leaks"), ("breach", "Breach reports", "leaks"), ("package", "Malicious packages", "intel"), ("infrastructure", "C2 and tool exposure", "intel")):
        found = sources.get(key)
        state = {"current": "current", "stale": "stale", "empty": "no_data", "not_loaded": "not_loaded", "unavailable": "unavailable", "not_needed": "not_performed"}[found["state"]] if found else "not_performed"
        if found and state == "current" and age_days(org["correlated_at"]) > 7:
            state = "stale"
        rows.append({"key": key, "label": label, "state": state, "updated_at": found and (found["updated_at"] or org["correlated_at"]) or "", "text": (found["text"] or (f"{found['records']:,} records" if found["records"] is not None else "")) if found else "Select Refresh Analysis.", "go": go})
    return rows


def overview(org_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    now_ = _figures(org_id, user)
    with connect() as db:
        org = organization(db, org_id, user)
        imports = {r[0]: r[1] for r in db.execute("SELECT status, COUNT(*) FROM aem_imports WHERE org_id=? AND format NOT IN ('inventory','cyclonedx') GROUP BY 1", (org_id,))}
        assessed_at = db.execute("SELECT MAX(o.observed_at) FROM aem_observations o JOIN aem_imports i ON i.id=o.import_id WHERE o.org_id=? AND i.format NOT IN ('inventory','cyclonedx')", (org_id,)).fetchone()[0] or ""
        past = [dict(r) for r in db.execute("SELECT day, counts FROM aem_snapshots WHERE org_id=? AND day<? AND day>=? ORDER BY day", (org_id, now()[:10], days_ago(45)[:10]))]
        recent = _recent(db, org_id)
    week = [p for p in past if p["day"] <= days_ago(7)[:10]]
    before = week[-1] if week else past[0] if past else None
    counts = now_["found"]["counts"]
    return {"organization": org, "figures": now_["figures"], "before": {"day": before["day"], "figures": json.loads(before["counts"])} if before else None, "assets": now_["assets"], "findings": counts, "urgent": now_["found"]["items"], "applicability": now_["states"], "exploited": now_["exploited"],
            "relevance": now_["intel"]["counts"], "alerts": now_["intel"]["items"], "leaks": {"records": now_["leaks"]["counts"], "findings": now_["exposure"], "items": now_["leaks"]["items"]}, "recent": recent,
            "coverage": _data_state(org, now_["assets"], {"complete": imports.get("complete", 0), "failed": imports.get("failed", 0)}, assessed_at),
            "data": {"vulnerabilities": bool(pocindex_mod.state.get("ready")), "last_run": org["run_json"], "evaluated_at": org["evaluated_at"], "correlated_at": org["correlated_at"]}}
