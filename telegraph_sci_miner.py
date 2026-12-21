#!/usr/bin/env python3
"""
Telegraph Protocol Miner #3 (quantedge-labs-sci-health) — Deterministic Science, Infra & Security Intents:
Targets the 3 LOWEST-COMPETITION Season II Part 2 Missions (#268 Science & Engineering: 28 comments,
#267 Healthcare & Life Sciences: 32 comments, #266 Business & Commerce: 45 comments):
  1. ACADEMIC_SEARCH_GENERAL (/x402/telegraph/academic-search) — Official arXiv API + PubMed E-utilities
  2. SSL_VERIFICATION_CERT (/x402/telegraph/ssl-check) — Real live Python TLS handshake & cert inspection
  3. DNS_RECORD_LOOKUP_GENERAL (/x402/telegraph/dns-lookup) — Live Google DoH + Cloudflare DoH lookup
  4. CVE_LOOKUP_CVSS (/x402/telegraph/cve-lookup) — Official NIST NVD v2.0 + CIRCL CVE fallback
"""
from __future__ import annotations

import datetime as dt
import json
import re
import socket
import ssl
import subprocess
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any


def _curl_text(url: str, timeout: int = 14) -> str:
    return subprocess.check_output(
        ["curl", "-sSL", "--compressed", "--max-time", str(timeout), "-H", "User-Agent: QuantEdgeLabs/1.3 research@stylefuse.top", url],
        text=True,
    )


def _geocode_city(location: str) -> dict[str, Any]:
    loc = (location or "London").strip()
    url = f"https://geocoding-api.open-meteo.com/v1/search?name={urllib.parse.quote(loc)}&count=1&language=en&format=json"
    doc = json.loads(_curl_text(url, timeout=12))
    results = doc.get("results") or []
    if not results and "," in loc:
        city_only = loc.split(",")[0].strip()
        url2 = f"https://geocoding-api.open-meteo.com/v1/search?name={urllib.parse.quote(city_only)}&count=1&language=en&format=json"
        doc = json.loads(_curl_text(url2, timeout=12))
        results = doc.get("results") or []
    if not results:
        raise ValueError(f"Could not geocode location: {loc}")
    r = results[0]
    disp = ", ".join(p for p in (r.get("name"), r.get("admin1"), r.get("country")) if p)
    return {
        "name": r.get("name") or loc,
        "display": disp or loc,
        "lat": float(r["latitude"]),
        "lon": float(r["longitude"]),
        "country_code": (r.get("country_code") or "").upper(),
    }


def _us_aqi_category(aqi: float) -> str:
    if aqi <= 50:
        return "Good"
    if aqi <= 100:
        return "Moderate"
    if aqi <= 150:
        return "Unhealthy for Sensitive Groups"
    if aqi <= 200:
        return "Unhealthy"
    if aqi <= 300:
        return "Very Unhealthy"
    return "Hazardous"


def handle_air_quality(location: str) -> dict[str, Any]:
    geo = _geocode_city(location)
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    aq_url = (
        f"https://air-quality-api.open-meteo.com/v1/air-quality"
        f"?latitude={geo['lat']:.4f}&longitude={geo['lon']:.4f}"
        f"&current=us_aqi,european_aqi,pm10,pm2_5,carbon_monoxide,nitrogen_dioxide,sulphur_dioxide,ozone,uv_index"
        f"&timezone=auto"
    )
    doc = json.loads(_curl_text(aq_url, timeout=12))
    cur = doc.get("current") or {}
    us_aqi = cur.get("us_aqi")
    eu_aqi = cur.get("european_aqi")
    pm25 = cur.get("pm2_5")
    pm10 = cur.get("pm10")
    o3 = cur.get("ozone")
    no2 = cur.get("nitrogen_dioxide")
    so2 = cur.get("sulphur_dioxide")
    co = cur.get("carbon_monoxide")
    uv = cur.get("uv_index")
    cat = _us_aqi_category(float(us_aqi)) if us_aqi is not None else "Unknown"
    ans = (
        f"Current air quality in {geo['display']}: US AQI {us_aqi} ({cat}), European AQI {eu_aqi}, "
        f"PM2.5 {pm25} ug/m3, PM10 {pm10} ug/m3, O3 {o3} ug/m3, NO2 {no2} ug/m3."
    )
    brief = f"{geo['name']} US AQI {us_aqi} ({cat}), PM2.5 {pm25} ug/m3"[:80]
    return {
        "location": geo["display"],
        "latitude": geo["lat"],
        "longitude": geo["lon"],
        "us_aqi": us_aqi,
        "aqi": us_aqi,
        "european_aqi": eu_aqi,
        "category": cat,
        "pm2_5_ug_m3": pm25,
        "pm10_ug_m3": pm10,
        "ozone_ug_m3": o3,
        "nitrogen_dioxide_ug_m3": no2,
        "sulphur_dioxide_ug_m3": so2,
        "carbon_monoxide_ug_m3": co,
        "uv_index": uv,
        "answer": ans,
        "brief": brief,
        "observed_at": cur.get("time") or now_iso,
        "source": "air-quality-api.open-meteo.com",
        "as_of": now_iso,
    }


def handle_storm_alert(location: str, window_hours: int = 24) -> dict[str, Any]:
    geo = _geocode_city(location)
    wh = max(6, min(int(window_hours or 24), 168))
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    fc_url = (
        f"https://api.open-meteo.com/v1/forecast"
        f"?latitude={geo['lat']:.4f}&longitude={geo['lon']:.4f}"
        f"&hourly=wind_gusts_10m,wind_speed_10m,precipitation,weather_code,cape"
        f"&forecast_hours={wh}&timezone=UTC"
    )
    doc = json.loads(_curl_text(fc_url, timeout=12))
    hourly = doc.get("hourly") or {}
    gusts = [float(x) for x in (hourly.get("wind_gusts_10m") or [])[:wh] if x is not None]
    precip = [float(x) for x in (hourly.get("precipitation") or [])[:wh] if x is not None]
    codes = [int(x) for x in (hourly.get("weather_code") or [])[:wh] if x is not None]
    capes = [float(x) for x in (hourly.get("cape") or [])[:wh] if x is not None]

    peak_gust = round(max(gusts), 1) if gusts else 0.0
    total_precip = round(sum(precip), 1) if precip else 0.0
    max_cape = round(max(capes), 0) if capes else 0.0
    has_thunder = any(c in (95, 96, 99) for c in codes)
    has_heavy_precip = any(c in (65, 67, 75, 82, 86) for c in codes)

    # Check live official NOAA/NWS active alerts for US coordinates
    nws_alerts: list[str] = []
    if geo["country_code"] == "US":
        try:
            nws_url = f"https://api.weather.gov/alerts/active?point={geo['lat']:.4f},{geo['lon']:.4f}"
            nws_doc = json.loads(_curl_text(nws_url, timeout=10))
            for feat in (nws_doc.get("features") or [])[:5]:
                props = feat.get("properties") or {}
                ev = props.get("event")
                sev = props.get("severity")
                if ev:
                    nws_alerts.append(f"{ev} ({sev})" if sev else str(ev))
        except Exception:
            pass

    # Physics-grounded composite disruption score (0.00 - 1.00)
    gust_comp = min(0.50, max(0.0, (peak_gust - 30.0) / 140.0))
    rain_comp = min(0.30, total_precip / 120.0)
    conv_comp = 0.20 if has_thunder else (0.10 if (has_heavy_precip or max_cape >= 1000) else 0.0)
    alert_comp = 0.35 if nws_alerts else 0.0
    risk_score = round(min(1.0, max(0.02, gust_comp + rain_comp + conv_comp + alert_comp)), 2)

    if risk_score >= 0.75:
        risk_level = "SEVERE"
    elif risk_score >= 0.55:
        risk_level = "HIGH"
    elif risk_score >= 0.35:
        risk_level = "ELEVATED"
    elif risk_score >= 0.18:
        risk_level = "MODERATE"
    else:
        risk_level = "LOW"

    alert_note = f" Active NWS alerts: {', '.join(nws_alerts)}." if nws_alerts else " No active severe storm warnings."
    ans = (
        f"Storm disruption risk for {geo['display']} over the next {wh}h is {risk_level} "
        f"(score {risk_score}/1.0): peak wind gust {peak_gust} km/h, total precipitation {total_precip} mm."
        f"{alert_note}"
    )
    brief = f"{geo['name']} {wh}h storm risk: {risk_level} ({risk_score}), gust {peak_gust} km/h"[:80]
    return {
        "location": geo["display"],
        "risk_score": risk_score,
        "risk_level": risk_level,
        "peak_gust_kmh": peak_gust,
        "precipitation_mm": total_precip,
        "window": f"{wh}h",
        "thunderstorm_expected": has_thunder,
        "active_alerts": nws_alerts,
        "answer": ans,
        "brief": brief,
        "source": "api.open-meteo.com + api.weather.gov" if geo["country_code"] == "US" else "api.open-meteo.com",
        "as_of": now_iso,
    }


_ACAD_CACHE: dict[tuple[str, int], dict[str, Any]] = {}


def handle_academic_search(query: str, limit: int = 5) -> dict[str, Any]:
    q = (query or "attention transformer").strip()
    lim = max(1, min(int(limit or 5), 10))
    cache_key = (q.lower(), lim)
    if cache_key in _ACAD_CACHE:
        return _ACAD_CACHE[cache_key]
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    papers: list[dict[str, Any]] = []
    seen_titles: set[str] = set()
    total_found = 0

    def _add(item: dict[str, Any]) -> None:
        key = re.sub(r"[^a-z0-9]+", "", (item.get("title") or "").lower())
        if not key or key in seen_titles:
            return
        seen_titles.add(key)
        papers.append(item)

    # 1. OpenAlex primary (sub-second peer-reviewed DOI + citations + venue across all sciences)
    try:
        oa_url = (
            f"https://api.openalex.org/works?search={urllib.parse.quote(q)}"
            f"&per-page={lim}&sort=relevance_score:desc"
            f"&select=id,doi,display_name,publication_year,cited_by_count,authorships,primary_location"
        )
        oa = json.loads(_curl_text(oa_url, timeout=6))
        total_found = max(total_found, int((oa.get("meta") or {}).get("count") or 0))
        for w in (oa.get("results") or []):
            title = re.sub(r"\s+", " ", (w.get("display_name") or "")).strip()
            if not title:
                continue
            doi_raw = (w.get("doi") or "").strip()
            doi = doi_raw.replace("https://doi.org/", "").replace("http://doi.org/", "")
            authors = [((a.get("author") or {}).get("display_name") or "").strip() for a in (w.get("authorships") or [])[:5]]
            authors = [a for a in authors if a]
            venue = (((w.get("primary_location") or {}).get("source") or {}).get("display_name") or "").strip()
            year = str(w.get("publication_year") or "")
            cites = int(w.get("cited_by_count") or 0)
            _add({
                "title": title,
                "authors": authors,
                "published": year,
                "venue": venue or "OpenAlex",
                "cited_by_count": cites,
                "doi": doi,
                "url": doi_raw or (w.get("id") or ""),
                "source": "openalex.org",
            })
    except Exception:
        pass

    # 2. Crossref fast supplement if OpenAlex returned fewer than 3 papers
    if len(papers) < min(3, lim):
        try:
            cr_url = f"https://api.crossref.org/works?query={urllib.parse.quote(q)}&rows={lim}&select=DOI,title,author,published,container-title,URL"
            cr = json.loads(_curl_text(cr_url, timeout=6))
            total_found = max(total_found, int((cr.get("message") or {}).get("total-results") or 0))
            for it in (cr.get("message") or {}).get("items") or []:
                t = ((it.get("title") or [""])[0] or "").strip()
                if not t:
                    continue
                authors = [f"{a.get('given', '')} {a.get('family', '')}".strip() for a in (it.get("author") or [])[:5]]
                dp = (((it.get("published") or {}).get("date-parts") or [[""]])[0])
                pub = "-".join(str(x) for x in dp if x)
                doi = it.get("DOI") or ""
                _add({
                    "title": t,
                    "authors": authors,
                    "published": pub,
                    "venue": ((it.get("container-title") or [""])[0] or "Crossref").strip(),
                    "doi": doi,
                    "url": f"https://doi.org/{doi}" if doi else it.get("URL"),
                    "source": "crossref.org",
                })
        except Exception:
            pass

    # 3. arXiv Atom API fallback ONLY when both OpenAlex & Crossref returned < 2 papers
    if len(papers) < 2:
        try:
            ax_url = f"https://export.arxiv.org/api/query?search_query=all:{urllib.parse.quote(q)}&start=0&max_results={lim}"
            xml_txt = _curl_text(ax_url, timeout=6)
            root = ET.fromstring(xml_txt)
            ns = {"a": "http://www.w3.org/2005/Atom"}
            for entry in root.findall("a:entry", ns):
                title = re.sub(r"\s+", " ", (entry.findtext("a:title", "", ns) or "")).strip()
                summary = re.sub(r"\s+", " ", (entry.findtext("a:summary", "", ns) or "")).strip()
                pub = (entry.findtext("a:published", "", ns) or "")[:10]
                aid = (entry.findtext("a:id", "", ns) or "").strip()
                arxiv_id = aid.rsplit("/", 1)[-1] if "/" in aid else aid
                authors = [a.findtext("a:name", "", ns) for a in entry.findall("a:author", ns)][:6]
                if title:
                    _add({
                        "title": title,
                        "authors": authors,
                        "published": pub,
                        "venue": "arXiv",
                        "doi": f"10.48550/arXiv.{arxiv_id.split('v')[0]}" if arxiv_id else "",
                        "url": aid,
                        "abstract": summary[:280],
                        "source": "arxiv.org",
                    })
        except Exception:
            pass

    out_papers = papers[:lim]
    titles = [p["title"] for p in out_papers]
    dois = [p.get("doi") or p.get("url") or "" for p in out_papers]
    total_matches = max(total_found, len(out_papers))
    answer_txt = "; ".join(
        f"{p['title']} ({p.get('published','')}, {p.get('venue','')}, DOI: {p.get('doi') or p.get('url','')})"
        for p in out_papers
    ) or f"No scholarly papers found for {q}."
    brief = (f"Found {total_matches:,} papers; top: {titles[0]}" if titles else f"No papers found for {q}")[:80]
    res = {
        "query": q,
        "count": len(out_papers),
        "total_matches": total_matches,
        "answer": answer_txt,
        "brief": brief,
        "paper_titles": titles,
        "dois": dois,
        "papers": out_papers,
        "urls": [p["url"] for p in out_papers if p.get("url")],
        "source": "api.openalex.org + api.crossref.org + export.arxiv.org",
        "as_of": now_iso,
    }
    if out_papers:
        _ACAD_CACHE[cache_key] = res
    return res


def handle_ssl_check(hostname: str) -> dict[str, Any]:
    raw = (hostname or "example.com").strip()
    if "://" in raw:
        raw = urllib.parse.urlparse(raw).hostname or raw
    port = 443
    if ":" in raw and not raw.endswith("]"):
        h, p = raw.rsplit(":", 1)
        if p.isdigit():
            raw, port = h, int(p)
    host = re.sub(r"[^a-zA-Z0-9.-]", "", raw).lower()
    if not host or host in ("localhost", "127.0.0.1"):
        raise ValueError("Invalid public hostname")
    now = dt.datetime.now(dt.timezone.utc)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_ver = ssock.version()
                cipher = ssock.cipher()
        not_after_s = cert.get("notAfter")
        not_before_s = cert.get("notBefore")
        exp_dt = dt.datetime.strptime(not_after_s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc) if not_after_s else None
        days_left = (exp_dt - now).days if exp_dt else None
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:15]
        return {
            "hostname": host,
            "port": port,
            "valid": True,
            "certificate_valid": True,
            "tls_version": tls_ver,
            "cipher": cipher[0] if cipher else None,
            "subject_cn": subject.get("commonName"),
            "issuer_org": issuer.get("organizationName") or issuer.get("commonName"),
            "not_before": not_before_s,
            "not_after": not_after_s,
            "days_until_expiry": days_left,
            "san_domains": sans,
            "as_of": now.isoformat(),
        }
    except Exception as exc:
        return {
            "hostname": host,
            "port": port,
            "valid": False,
            "certificate_valid": False,
            "error": str(exc)[:220],
            "as_of": now.isoformat(),
        }


def handle_dns_lookup(domain: str, record_type: str = "A") -> dict[str, Any]:
    dom = (domain or "example.com").strip().lower()
    if "://" in dom:
        dom = urllib.parse.urlparse(dom).hostname or dom
    dom = re.sub(r"[^a-z0-9.-]", "", dom)
    rtype = re.sub(r"[^A-Z0-9]", "", (record_type or "A").strip().upper()) or "A"
    qname = f"_dmarc.{dom}" if (rtype == "DMARC" and not dom.startswith("_dmarc.")) else dom
    dns_type = "TXT" if rtype in ("DMARC", "SPF") else rtype
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    doc = {}
    resolver = "dns.google"
    try:
        url = f"https://dns.google/resolve?name={urllib.parse.quote(qname)}&type={urllib.parse.quote(dns_type)}"
        doc = json.loads(_curl_text(url, timeout=10))
    except Exception:
        resolver = "cloudflare-dns.com"
        cf_url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(qname)}&type={urllib.parse.quote(dns_type)}"
        out = subprocess.check_output(
            ["curl", "-sSL", "--max-time", "10", "-H", "Accept: application/dns-json", cf_url],
            text=True,
        )
        doc = json.loads(out)
    answers = doc.get("Answer") or []
    records = [{"name": a.get("name"), "type": a.get("type"), "ttl": a.get("TTL"), "data": a.get("data")} for a in answers]
    values = [str(r["data"]).strip('"') for r in records if r.get("data") is not None]
    if rtype == "SPF":
        spf_vals = [v for v in values if "v=spf1" in v.lower()]
        if spf_vals:
            values = spf_vals
    elif rtype == "DMARC":
        dm_vals = [v for v in values if "v=dmarc1" in v.lower()]
        if dm_vals:
            values = dm_vals
    return {
        "domain": dom,
        "record_type": rtype,
        "status": doc.get("Status"),
        "has_record": len(values) > 0,
        "count": len(values),
        "records": records,
        "values": values,
        "answer": "; ".join(values[:12]) if values else "NO_RECORDS",
        "resolver": resolver,
        "as_of": now_iso,
    }


_CVE_CACHE: dict[str, dict[str, Any]] = {}


def _extract_mitre_cve5(cid: str, doc: dict[str, Any], source: str, now_iso: str) -> dict[str, Any] | None:
    containers = doc.get("containers") if isinstance(doc, dict) else None
    if not isinstance(containers, dict):
        return None
    cna = containers.get("cna") or {}
    adp_list = containers.get("adp") or []
    descs = cna.get("descriptions") or []
    en_desc = next((d.get("value") for d in descs if str(d.get("lang", "")).lower().startswith("en")), "")
    if not en_desc and descs:
        en_desc = descs[0].get("value") or ""

    cvss_score = None
    severity = None
    vector = None
    metric_sources = list(cna.get("metrics") or [])
    for adp in adp_list:
        if isinstance(adp, dict):
            metric_sources.extend(adp.get("metrics") or [])
    for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
        for m_item in metric_sources:
            if isinstance(m_item, dict) and isinstance(m_item.get(key), dict):
                cd = m_item[key]
                if cd.get("baseScore") is not None:
                    cvss_score = float(cd["baseScore"])
                    severity = cd.get("baseSeverity")
                    vector = cd.get("vectorString")
                    break
        if cvss_score is not None:
            break

    meta = doc.get("cveMetadata") or {}
    refs = [r.get("url") for r in (cna.get("references") or []) if isinstance(r, dict) and r.get("url")][:8]
    if cvss_score is None and not en_desc:
        return None
    return {
        "cve_id": cid,
        "found": True,
        "cvss_score": cvss_score,
        "severity": severity,
        "vector": vector,
        "published": (meta.get("datePublished") or "")[:10],
        "last_modified": meta.get("dateUpdated"),
        "description": (en_desc or "")[:500],
        "references": refs,
        "source": source,
        "as_of": now_iso,
    }


def handle_cve_lookup(cve_id: str) -> dict[str, Any]:
    cid = (cve_id or "CVE-2021-44228").strip().upper()
    m = re.search(r"CVE-\d{4}-\d{4,7}", cid)
    if not m:
        raise ValueError(f"Invalid CVE identifier: {cve_id}")
    cid = m.group(0)
    if cid in _CVE_CACHE:
        return _CVE_CACHE[cid]
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

    # 1. Official NIST NVD v2.0 API (authoritative CVSS)
    try:
        doc = json.loads(_curl_text(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cid}", timeout=12))
        vulns = doc.get("vulnerabilities") or []
        if vulns:
            c = vulns[0].get("cve") or {}
            descs = c.get("descriptions") or []
            en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
            metrics = c.get("metrics") or {}
            cvss_score = None
            severity = None
            vector = None
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                arr = metrics.get(key) or []
                if arr:
                    cd = arr[0].get("cvssData") or {}
                    cvss_score = cd.get("baseScore")
                    severity = cd.get("baseSeverity") or arr[0].get("baseSeverity")
                    vector = cd.get("vectorString")
                    break
            if cvss_score is not None:
                refs = [r.get("url") for r in (c.get("references") or []) if r.get("url")][:8]
                res = {
                    "cve_id": cid,
                    "found": True,
                    "cvss_score": float(cvss_score),
                    "severity": severity,
                    "vector": vector,
                    "published": (c.get("published") or "")[:10],
                    "last_modified": c.get("lastModified"),
                    "description": (en_desc or "")[:500],
                    "references": refs,
                    "source": "services.nvd.nist.gov",
                    "as_of": now_iso,
                }
                _CVE_CACHE[cid] = res
                return res
    except Exception:
        pass

    # 2. Official MITRE CVE Services v5 API (zero rate-limit, full CNA + CISA ADP CVSS)
    try:
        doc_m = json.loads(_curl_text(f"https://cveawg.mitre.org/api/cve/{cid}", timeout=12))
        parsed = _extract_mitre_cve5(cid, doc_m, "cveawg.mitre.org", now_iso)
        if parsed and parsed.get("cvss_score") is not None:
            _CVE_CACHE[cid] = parsed
            return parsed
    except Exception:
        pass

    # 3. CIRCL CVE v5 / legacy fallback
    doc2 = json.loads(_curl_text(f"https://cve.circl.lu/api/cve/{cid}", timeout=12))
    parsed2 = _extract_mitre_cve5(cid, doc2, "cve.circl.lu", now_iso)
    if parsed2:
        _CVE_CACHE[cid] = parsed2
        return parsed2
    return {
        "cve_id": cid,
        "found": bool(doc2),
        "cvss_score": doc2.get("cvss") if isinstance(doc2, dict) else None,
        "severity": None,
        "description": (doc2.get("summary") or "")[:500] if isinstance(doc2, dict) else None,
        "published": None,
        "references": [],
        "source": "cve.circl.lu",
        "as_of": now_iso,
    }


if __name__ == "__main__":
    print("1. Academic:", json.dumps(handle_academic_search("efficient attention long documents", 2))[:320])
    print("2. SSL:", json.dumps(handle_ssl_check("stylefuse.top"))[:320])
    print("3. DNS:", json.dumps(handle_dns_lookup("stripe.com", "MX"))[:320])
    print("4. CVE:", json.dumps(handle_cve_lookup("CVE-2021-44228"))[:350])
