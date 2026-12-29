"""Helpers for the tests of the IOC Search providers. No request leaves the computer."""
import copy
import json
import re
import subprocess
from pathlib import Path

import intel_query as iq
from ai_provider_normalizers import may_export

ROOT = Path(__file__).resolve().parent.parent
KEY, OTHER, SERVER = "synthetic-key/one+", "synthetic-key-two", "synthetic-server-key"
STORES = {"fofa": ("FOFA_CACHE", "_FOFA_INTERVAL"), "zoomeye": ("ZOOMEYE_CACHE", "_ZOOMEYE_INTERVAL"), "netlas": ("_NETLAS_CACHE", "_NETLAS_INTERVAL"), "leakix": ("LEAKIX_CACHE", "_LEAKIX_INTERVAL"),
          "silentpush": ("SILENT_PUSH_CACHE", "_SILENT_PUSH_INTERVAL"), "validin": ("VALIDIN_CACHE", "_VALIDIN_INTERVAL"),
          "censys": ("_CENSYS_CACHE", "_CENSYS_INTERVAL"), "dnsdumpster": ("_DNSDUMPSTER_CACHE", "_DNSDUMPSTER_INTERVAL"), "driftnet": ("DRIFTNET_CACHE", "_DRIFTNET_INTERVAL"), "etugen": ("_ETUGEN_CACHE", "_ETUGEN_INTERVAL"),
          "urlscan": ("_URLSCAN_CACHE", "_URLSCAN_INTERVAL"), "archive": ("_ARCHIVE_CACHE", "_ARCHIVE_INTERVAL"), "commoncrawl": ("_COMMONCRAWL_CACHE", "_COMMONCRAWL_INTERVAL"), "urlhaus": ("_URLHAUS_CACHE", "_URLHAUS_INTERVAL"),
          "phishstats": ("_PHISHSTATS_CACHE", "_PHISHSTATS_INTERVAL"), "orkl": ("_ORKL_CACHE", "_ORKL_INTERVAL"), "threatactorusernames": ("_USERNAMES_CACHE", "_USERNAMES_INTERVAL"), "crtsh": ("_CRTSH_CACHE", "_CRTSH_INTERVAL"), "ripe": ("_RIPE_CACHE", "_RIPE_INTERVAL"),
          "ransomlook": ("_RL_CACHE", "_RL_INTERVAL"), "rwlive": ("_RWLIVE_CACHE", "_RWLIVE_INTERVAL"), "twitter": ("_TWITTER_CACHE", "_TWITTER_INTERVAL")}
SECRET_HEADERS = ("API-KEY", "api-key", "X-API-KEY", "X-API-Key", "API-Key", "Auth-Key")


class Reply:
    def __init__(self, data, status=200, headers=None):
        self.data, self.status_code, self.headers, self.url = data, status, headers or {}, ""
        self.text = "" if data is None else data.decode() if isinstance(data, bytes) else json.dumps(data)

    def iter_content(self, size):
        data = self.text.encode()
        yield from (data[i:i + size] for i in range(0, len(data), size))

    def close(self):
        pass

    def json(self):
        if self.data is None:
            raise ValueError("no JSON")
        if isinstance(self.data, bytes):
            return json.loads(self.text)
        return copy.deepcopy(self.data)


class Call:
    def __init__(self, method, url, kw):
        self.method, self.url, self.headers = method, url, dict(kw.get("headers") or {})
        self.params, self.body, self.form = dict(kw.get("params") or {}), kw.get("json"), kw.get("data")
        self.key = self.params.pop("key", None) or next((self.headers[h] for h in SECRET_HEADERS if h in self.headers), "") or self.headers.get("Authorization", "").removeprefix("Bearer ")


def recorder(monkeypatch, provider, base, answer):
    """Records the requests. `reply` is a reply, an exception or a function of the call."""
    for name in (*iq.SERVER_KEY_ENVS.get(provider, ()), *([iq.SHARED_KEY_SWITCHES[provider]] if provider in iq.SHARED_KEY_SWITCHES else []), "MANTIS_CENSYS_SHARED_ORG", "CENSYS_ORG_ID", "CENSYS_ORGANIZATION_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("MANTIS_MODE", "workstation")
    store, interval = STORES[provider]
    monkeypatch.setattr(iq, store, {})
    monkeypatch.setattr(iq, interval, 0)
    monkeypatch.setattr(iq, "_ACCESS_STATES", {})
    monkeypatch.setattr(iq, "_SHODAN_NEXT", {})

    class Recorder:
        calls, reply = [], Reply(answer)
    Recorder.store = lambda: getattr(iq, store)

    def send(method):
        def request(url, **kw):
            assert url.startswith(base), url
            Recorder.calls.append(Call(method, url[len(base):], kw))
            reply = Recorder.reply(Recorder.calls[-1]) if callable(Recorder.reply) else Recorder.reply
            if isinstance(reply, Exception):
                raise reply
            reply.url = url
            return reply
        return request
    monkeypatch.setattr(iq.requests, "get", send("GET"))
    monkeypatch.setattr(iq.requests, "post", send("POST"))
    monkeypatch.setattr(iq.requests, "request", lambda method, url, **kw: send(method)(url, **kw))
    return Recorder


def as_analyst(name, action):
    token = iq.LOOKUP_USER.set(name)
    try:
        return action()
    finally:
        iq.LOOKUP_USER.reset(token)


VIEW = r"""
const fs = require('fs'), vm = require('vm');
const window = { addEventListener() {} }, box0 = vm.createContext({ window, document: { addEventListener(name, fn) { (window.on ||= {})[name] = [...(window.on[name] || []), fn]; }, documentElement: {}, getElementById: () => null, querySelectorAll: () => [] }, console, setTimeout, URL, IntersectionObserver: class {}, localStorage: { getItem: () => null, setItem() {} } });
const load = f => vm.runInContext(fs.readFileSync(process.argv[1] + '/' + f, 'utf8'), box0);
const { mode, name, items, allowed } = JSON.parse(fs.readFileSync(0, 'utf8'));
load('app-utils.js');
let run;
if (mode === 'state') { load('ioc-search.js'); run = d => { const v = window.IocSearch.classifyResponse(d); return { ...v, text: window.IocSearch.explain(v.status, v.message, 'Local') }; }; }
else if (mode === 'classify') { load('ioc-search.js'); const S = window.IocSearch; run = d => { const v = S.classifyResponse(d); return { ...v, text: S.explain(v.status, v.message, name) }; }; }
else {
    window.IocSearch = { dateTime: String }; load('ioc-virustotal.js'); load('ioc-observations.js'); for (const f of ['local', 'aof', 'c2-exposure', 'local-yara', 'galaxy-kb', 'vulnerability-intel', 'cti-articles', 'x-monitor']) load(`ioc-${f}.js`);
    for (const f of ['fofa', 'zoomeye', 'netlas', 'leakix', 'silentpush', 'validin', 'censys', 'dnsdumpster', 'driftnet', 'etugen', 'urlscan', 'captures', 'internet-archive', 'commoncrawl', 'urlhaus', 'phishstats', 'openphish', 'orkl', 'threatcluster', 'misp', 'threatactorusernames', 'netapi', 'crtsh', 'ripestat', 'claims', 'ransomlook', 'ransomwarelive', 'twitter', 'tweetfeed', 'ktip']) load(`ioc-${f}.js`);
    // Uses the filter of the DNS table: items are [result, [[field, value], ...]], a step is ['page', 1].
    const use = ([data, steps]) => {
        const card = window[name].sections(data).find(s => s.html.includes('data-vld-dns')), out = { innerHTML: '' }, box = { dataset: { vldDns: /data-vld-dns="([^"]*)"/.exec(card.html)[1] }, querySelector: () => out };
        steps.forEach(([field, value]) => field === 'page' ? window.on.click.forEach(f => f({ target: { closest: q => q === '[data-vld]' ? { dataset: { vld: 'page', step: value }, closest: () => box } : null } }))
            : window.on.input.forEach(f => f({ target: { dataset: { vldField: field }, value, closest: () => box } })));
        return out.innerHTML;
    };
    // Uses a table of ioc-observations.js: items are [result, steps]. A step is ['search', text], ['filter:key', value], ['set', 'key=value'], ['open', 0] or ['page', 1].
    const table = ([data, steps]) => {
        const html = window[name].sections(data).map(s => s.html).join(''), id = /data-obs-grid="([^"]*)"/.exec(html)[1].replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&'), out = { innerHTML: '' }, box = { dataset: { obsGrid: id }, querySelector: () => out };
        box.closest = () => box;
        Object.defineProperty(box, 'outerHTML', { set(v) { out.innerHTML = v; } });
        vm.runInContext('document', box0).querySelectorAll = q => q === '[data-obs-grid]' ? [box] : [];
        steps.forEach(([field, value]) => {
            const dataset = field === 'page' ? { obsPage: String(value) } : field === 'open' ? { obsOpen: String(value) } : field === 'set' ? { obsSet: value } : { obsField: field }, closest = q => q === '[data-obs-grid]' ? box : ['page', 'open', 'set'].includes(field) && q.startsWith('[data-obs-page]') ? { dataset, closest } : null;
            (window.on[dataset.obsField ? 'input' : 'click'] || []).forEach(f => f({ target: { dataset, value, closest }, preventDefault() {} }));
        });
        return out.innerHTML;
    };
    run = mode === 'local' ? d => window[name.split(':')[0]].sections(name.split(':')[1], d) : mode === 'extra' ? d => window[name].stateExtra(d) : mode === 'table' ? table : mode === 'use' ? use : mode === 'access' ? d => window.IocObservations.accessHtml(name, d) : mode === 'export' ? d => { window.MantisUtils.setExportAllowed(allowed); return window.IocKaspersky.forExport(d); } : d => window[name].sections(d);
}
console.log(JSON.stringify(items.map(run)));
"""


def node(mode, name, items):
    done = subprocess.run(["node", "-e", VIEW, str(ROOT / "frontend")], input=json.dumps({"mode": mode, "name": name, "items": items, "allowed": [s for s in iq.SOURCE_CAPABILITIES if may_export(s)]}), capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def view(name, *items):
    """The cards of each result as {title: html}."""
    return [{s["title"]: s["html"] for s in sections} for sections in node("view", name, list(items))]


def assert_safe(parts):
    # The bundled flags are the only pictures that a result may contain.
    page = re.sub(r'<img class="country-flag" src="assets/flags/[a-z]{2}\.svg" alt="" width="20" height="15" loading="lazy">', "", "".join(parts.values()))
    assert "<script" not in page and "<img" not in page and "javascript:" not in page and "undefined" not in page and "[object" not in page
    assert all("data-ai-withheld" in html for html in parts.values())
    return page
