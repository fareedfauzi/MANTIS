"""Which intelligence on this computer concerns an organization, and why.

Tier 1 holds alerts: a CVE that fits the installed version, a domain or name of the organization in a security report, a
malicious package in all its versions. What only names a product, an unknown version or a word waits in a review list (tier 2). No AI, and no request to a provider.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple

import cti_db
import pocindex_mod
import ransomware_intel

from . import applicability, products
from .db import Conflict, NotFound, audit, connect, loads, now, organization, user_name

MAX_ARTICLES = 5000
SOURCES = {"article": "CTI article", "kev": "CISA KEV", "ransomware": "Ransomware claim", "ransomware_trend": "Ransomware trend", "package": "Malicious package"}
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


def _ransomware(profile: _Profile, days: int) -> List[Dict[str, Any]]:
    since, items, trend = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(), [], []
    keys = {ransomware_intel._name_key(n): n for n in profile.names if _distinctive(n) or len(n) >= 5}
    for claim in ransomware_intel.stored_claims():
        when = claim.get("reported_at") or ""
        if when < since[:10]:
            continue
        domain, why = str(claim.get("domain") or "").lower(), []
        if own := next((d for d in profile.org["domains"] if domain == d or domain.endswith("." + d)), ""):
            why.append(_match("domain", f"The claimed victim has the domain {own}.", 1))
        if name := keys.get(ransomware_intel._name_key(claim["name"])):
            why.append(_match("name", f"The claimed victim is called {claim['name']}.", 1 if _distinctive(name) else 2))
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


def run(org_id: int, user: Dict[str, Any], days: int = 30) -> Dict[str, Any]:
    days, problems = max(1, min(int(days), 365)), []
    try:
        articles, total = _articles(days)
    except Exception as exc:  # an empty or new database has no tables
        articles, total = [], 0
        problems.append(f"CTI Articles could not be read ({type(exc).__name__}).")
    done = applicability.evaluate(org_id, user, {c for a in articles for c in a["cves"]})
    with connect() as db:
        org = organization(db, org_id, user)
        techs = [dict(r) for r in db.execute("SELECT t.*, COALESCE(a.approval,'approved') AS approval FROM aem_technologies t LEFT JOIN aem_assets a ON a.id=t.asset_id WHERE t.org_id=? AND t.superseded=0 AND COALESCE(a.approval,'approved')<>'excluded' ORDER BY t.origin", (org_id,))]
        rows = [loads(r, "evidence") for r in db.execute("""SELECT p.id, p.cve, COALESCE(NULLIF(p.override_state,''), p.state) AS state, p.asset_id, p.technology_id, p.evidence, a.value AS asset, a.approval, t.product, t.version, t.origin
            FROM aem_applicability p LEFT JOIN aem_assets a ON a.id=p.asset_id LEFT JOIN aem_technologies t ON t.id=p.technology_id WHERE p.org_id=? AND COALESCE(a.approval,'')<>'excluded'""", (org_id,))]
    profile, items = _Profile(org, techs, rows), []
    for article in articles:
        if why := match_article(profile, article["title"], article["content_text"] or article["excerpt"], article["cves"]):
            items.append({"source": "article", "ref": str(article["id"]), "title": article["title"], "url": article["url"], "at": article["at"], "matches": why})
    if done["ready"]:
        since = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
        for cve in profile.by_cve:
            intel = applicability.intelligence(cve)
            if intel.get("kev") and intel["kev_added"][:10] >= since and (why := _cve_matches(profile, [cve])):
                items.append({"source": "kev", "ref": cve, "title": f"{cve} is exploited: {intel['title'] or 'added to CISA KEV'}", "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "at": intel["kev_added"], "matches": why})
    else:
        problems.append("Vulnerability Intel is still being read or has no data yet. Run this again later.")
    claims = _ransomware(profile, days)
    if not ransomware_intel.stored_claims():
        problems.append("No ransomware claims are stored yet. Open Ransomware Intelligence once.")
    items += claims + _packages(techs)
    stamp, counts = now(), {"new": 0, "updated": 0, "tier1": 0, "tier2": 0}
    with connect(write=True) as db:
        organization(db, org_id, user)
        for item in items:
            item["matches"].sort(key=lambda m: m["tier"])
            tier, matches = item["matches"][0]["tier"], json.dumps(item["matches"][:40])
            counts[f"tier{tier}"] += 1
            old = db.execute("SELECT * FROM aem_relevance WHERE org_id=? AND source=? AND ref=?", (org_id, item["source"], item["ref"])).fetchone()
            if not old:
                db.execute("INSERT INTO aem_relevance(org_id, source, ref, title, url, published_at, tier, matches, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (org_id, item["source"], item["ref"], item["title"][:500], item["url"], item["at"], tier, matches, stamp, stamp))
                counts["new"] += 1
            elif old["matches"] != matches or old["title"] != item["title"][:500]:
                # A reviewed item keeps its decision. A stronger match is marked, so that nobody misses it.
                db.execute("UPDATE aem_relevance SET title=?, tier=?, matches=?, changed=MAX(changed, ?), updated_at=? WHERE id=?", (item["title"][:500], tier, matches, int(old["status"] != "new" and tier < old["tier"]), stamp, old["id"]))
                counts["updated"] += 1
        # What no longer matches leaves the list only when nobody worked on it.
        current = {(i["source"], i["ref"]) for i in items}
        for row in db.execute("SELECT id, source, ref FROM aem_relevance WHERE org_id=? AND status='new' AND published_at>=?", (org_id, (datetime.now(timezone.utc) - timedelta(days=days)).isoformat())).fetchall():
            if (row["source"], row["ref"]) not in current and not problems:
                db.execute("DELETE FROM aem_relevance WHERE id=?", (row["id"],))
        result = {**counts, "days": days, "articles": len(articles), "articles_skipped": max(0, total - len(articles)), "problems": problems, "applicability": done}
        db.execute("UPDATE aem_organizations SET correlated_at=?, run_json=? WHERE id=?", (stamp, json.dumps(result), org_id))
        audit(db, org_id, user, "correlated", "relevance", None, **counts)
    return result


# ---- Reading and decisions ----
def items(org_id: int, user: Dict[str, Any], view: str = "tier1", q: str = "", limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    clauses = {"tier1": "tier=1 AND (status='new' OR changed=1)", "tier2": "tier=2 AND (status='new' OR changed=1)", "reviewed": "status<>'new' AND changed=0"}
    if view not in clauses:
        raise ValueError("Choose tier1, tier2 or reviewed.")
    with connect() as db:
        organization(db, org_id, user)
        like = "%" + re.sub(r"([%_^])", r"^\1", q.strip()) + "%"
        where, args = f"org_id=? AND {clauses[view]} AND (title LIKE ? ESCAPE '^' OR matches LIKE ? ESCAPE '^')", (org_id, like, like)
        rows = [loads(r, "matches") for r in db.execute(f"SELECT * FROM aem_relevance WHERE {where} ORDER BY published_at DESC, id DESC LIMIT ? OFFSET ?", (*args, limit, offset))]
        return {"items": rows, "total": db.execute(f"SELECT COUNT(*) FROM aem_relevance WHERE {where}", args).fetchone()[0],
                "counts": {name: db.execute(f"SELECT COUNT(*) FROM aem_relevance WHERE org_id=? AND {clause}", (org_id,)).fetchone()[0] for name, clause in clauses.items()}}


def _item(db, org_id: int, item_id: int) -> Dict[str, Any]:
    row = db.execute("SELECT * FROM aem_relevance WHERE id=? AND org_id=?", (item_id, org_id)).fetchone()
    if not row:
        raise NotFound("This item does not exist.")
    return loads(row, "matches")


def assessment(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """The item with answers to who, what, when, where, why and what next. Every answer comes from stored records."""
    with connect() as db:
        organization(db, org_id, user)
        item = _item(db, org_id, item_id)
        ids = lambda field: sorted({m[field] for m in item["matches"] if m.get(field)})
        pick = lambda table, values: {r["id"]: dict(r) for r in db.execute(f"SELECT * FROM {table} WHERE org_id=? AND id IN ({','.join('?' * len(values))})", (org_id, *values))}
        assets, techs, rows = pick("aem_assets", ids("asset_id")), pick("aem_technologies", ids("technology_id")), pick("aem_applicability", ids("applicability_id"))
        evidence = pick("aem_observations", sorted({e for m in item["matches"] for e in m.get("evidence", [])}))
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


def decide(org_id: int, item_id: int, status: str, note: str, user: Dict[str, Any]) -> Dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"Choose {', '.join(STATUSES)}.")
    with connect(write=True) as db:
        organization(db, org_id, user)
        before = _item(db, org_id, item_id)["status"]
        reviewed = status != "new"
        db.execute("UPDATE aem_relevance SET status=?, note=?, reviewed_by=?, reviewed_at=?, changed=0, updated_at=? WHERE id=?", (status, note.strip()[:2000], user_name(user) if reviewed else "", now() if reviewed else "", now(), item_id))
        audit(db, org_id, user, status if reviewed else "reopened", "relevance", item_id, before=before)
    return assessment(org_id, item_id, user)


def to_finding(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """One finding for each affected asset and CVE, or one for the item when it names neither."""
    from . import findings
    with connect(write=True) as db:
        organization(db, org_id, user)
        item = _item(db, org_id, item_id)
        if item["finding_id"]:
            raise Conflict("This item already has a finding.")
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


def overview(org_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    from . import findings, inventory
    urgent = findings.findings(org_id, user, limit=8)
    states = applicability.rows(org_id, user, limit=1)
    exploited = applicability.rows(org_id, user, kev=True, limit=1)["total"]
    relevant, assets = items(org_id, user, limit=5), inventory.assets(org_id, user, limit=1)
    with connect() as db:
        org = organization(db, org_id, user)
        severities = {r[0]: r[1] for r in db.execute("SELECT f.severity, COUNT(*) FROM aem_findings f LEFT JOIN aem_assets a ON a.id=f.asset_id WHERE f.org_id=? AND f.status NOT IN ('resolved','dismissed') AND COALESCE(a.approval,'')<>'excluded' GROUP BY 1", (org_id,))}
    return {"organization": org, "assets": assets["counts"], "findings": urgent["counts"], "urgent": urgent["items"], "severities": severities, "applicability": states["counts"], "exploited": exploited, "relevance": relevant["counts"], "alerts": relevant["items"],
            "data": {"vulnerabilities": states["ready"], "last_run": org["run_json"], "evaluated_at": org["evaluated_at"], "correlated_at": org["correlated_at"]}}
