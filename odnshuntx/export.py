from __future__ import annotations

import csv
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from .helpers import now_str, ts_compact
from .result_model import DNSResult

# ═════════════════════════════════════════════════════════════════════════════
#   EXPORT
# ═════════════════════════════════════════════════════════════════════════════


def save_report(results: List[DNSResult],
                domain: str,
                cfg,
                extra_meta: Optional[dict] = None) -> Dict[str, str]:
    os.makedirs(cfg.output_dir, exist_ok=True)
    ts    = ts_compact()
    paths: Dict[str, str] = {}

    # ── metadata ──────────────────────────────────────────────────────────────
    secure_c   = sum(1 for r in results if r.dnssec == "SECURE")
    insecure_c = sum(1 for r in results if r.dnssec == "INSECURE")
    wildcard_c = sum(1 for r in results if r.wildcard)
    with_http  = sum(1 for r in results if r.http_status)
    clouds     = {}
    for r in results:
        if r.cloud:
            clouds[r.cloud] = clouds.get(r.cloud, 0) + 1

    meta = {
        "tool":        "ODNSHuntX",
        "version":     "v1.0",
        "developer":   "khaled.s.haddad",
        "website":     "owlsec.org",
        "timestamp":   now_str(),
        "domain":      domain,
        "dns_servers": cfg.dns_servers,
        "total":       len(results),
        "secure":      secure_c,
        "insecure":    insecure_c,
        "wildcards":   wildcard_c,
        "with_http":   with_http,
        "cloud_breakdown": clouds,
    }
    if extra_meta:
        meta.update(extra_meta)

    # ── JSON ──────────────────────────────────────────────────────────────────
    if cfg.save_json:
        p = os.path.join(cfg.output_dir, f"odnshuntx_{domain}_{ts}.json")
        payload = dict(meta)
        payload["results"] = [r.to_dict() for r in results]
        with open(p, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        paths["json"] = p

    # ── CSV ───────────────────────────────────────────────────────────────────
    if cfg.save_csv and results:
        p = os.path.join(cfg.output_dir, f"odnshuntx_{domain}_{ts}.csv")
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([
                "subdomain","ip","aaaa","cname","mx","txt","ns","soa","ptr",
                "dnssec","wildcard","ttl","http_status","http_title",
                "http_server","cloud","open_ports","timestamp",
            ])
            for r in results:
                w.writerow([
                    r.subdomain,
                    r.ip,
                    ";".join(r.aaaa_records),
                    r.cname or "",
                    ";".join(r.mx),
                    ";".join(r.txt),
                    ";".join(r.ns),
                    r.soa or "",
                    r.ptr or "",
                    r.dnssec,
                    r.wildcard,
                    r.ttl,
                    r.http_status or "",
                    r.http_title,
                    r.http_server,
                    r.cloud,
                    ";".join(str(p_) for p_ in r.open_ports),
                    r.timestamp,
                ])
        paths["csv"] = p

    # ── TXT ───────────────────────────────────────────────────────────────────
    if cfg.save_txt:
        p = os.path.join(cfg.output_dir, f"odnshuntx_{domain}_{ts}.txt")
        lines = [
            "ODNSHuntX v1.0  —  Advanced Subdomain Discovery & DNS Audit",
            "=" * 80,
            f"Domain      : {domain}",
            f"Generated   : {now_str()}",
            f"DNS Servers : {', '.join(cfg.dns_servers)}",
            f"Total Found : {len(results)}",
            f"DNSSEC OK   : {secure_c}",
            f"Wildcards   : {wildcard_c}",
            "=" * 80, "",
            f"{'Subdomain':<44} {'IP':<16} {'TTL':>6}  {'DNSSEC':<10} "
            f"{'HTTP':>5}  {'Cloud/CNAME'}",
            "─" * 100,
        ]
        for r in results:
            wc   = " [W]" if r.wildcard else ""
            http = str(r.http_status) if r.http_status else "---"
            cld  = r.cloud or (r.cname[:22] if r.cname else "")
            lines.append(
                f"{r.subdomain:<44} {r.ip:<16} {r.ttl:>6}  "
                f"{r.dnssec + wc:<10} {http:>5}  {cld}"
            )
        lines += [
            "", "─" * 80,
            "ODNSHuntX  ·  khaled.s.haddad  ·  owlsec.org",
        ]
        Path(p).write_text("\n".join(lines), encoding="utf-8")
        paths["txt"] = p

    # ── HTML ──────────────────────────────────────────────────────────────────
    if cfg.save_html:
        p = os.path.join(cfg.output_dir, f"odnshuntx_{domain}_{ts}.html")
        _save_html_report(p, results, domain, meta, clouds)
        paths["html"] = p

    return paths


def _save_html_report(path: str,
                      results: List[DNSResult],
                      domain: str,
                      meta: dict,
                      clouds: dict):
    def sc_color(status: Optional[int]) -> str:
        if not status:           return "#555"
        if status < 300:         return "#4caf50"
        if status < 400:         return "#ff9800"
        return "#f44336"

    def dnssec_color(s: str) -> str:
        return {"SECURE":"#4caf50","INSECURE":"#ff9800",
                "NXDOMAIN":"#f44336","WILDCARD":"#ff7043",
                "TIMEOUT":"#888","N/A":"#888","ERROR":"#f44336"}.get(s, "#eee")

    rows_html = ""
    for r in results:
        wc  = " ⚠" if r.wildcard else ""
        dns_c = dnssec_color(r.dnssec)
        hsc   = sc_color(r.http_status)
        http  = str(r.http_status) if r.http_status else "—"
        cld   = r.cloud or ""
        cn    = r.cname or ""
        v6    = ", ".join(r.aaaa_records[:2]) or "—"
        ips   = ", ".join(r.a_records) or "—"
        rows_html += f"""
        <tr>
          <td class="sub">{r.subdomain}</td>
          <td>{ips}</td>
          <td class="dim">{v6}</td>
          <td>{r.ttl}</td>
          <td style="color:{dns_c};font-weight:600">{r.dnssec}{wc}</td>
          <td style="color:{hsc}">{http}</td>
          <td class="dim">{r.http_title[:50] if r.http_title else ''}</td>
          <td style="color:#4fc3f7">{cld}</td>
          <td class="dim">{cn[:30]}</td>
          <td class="dim">{', '.join(str(x) for x in r.open_ports) or '—'}</td>
        </tr>"""

    cloud_rows = "".join(
        f"<tr><td>{k}</td><td>{v}</td></tr>"
        for k, v in sorted(clouds.items(), key=lambda x: -x[1])
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ODNSHuntX — {domain}</title>
<style>
  :root {{
    --bg: #0d0d0d; --bg2: #131313; --bg3: #1a1a2e;
    --border: #222; --cyan: #00e5ff; --green: #4caf50;
    --yellow: #ff9800; --red: #f44336; --dim: #555;
    --text: #ddd; --sub: #80d8ff;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Consolas','Fira Code',monospace; font-size: 13px; }}
  header {{ background: var(--bg3); padding: 24px 32px; border-bottom: 1px solid var(--border); }}
  header h1 {{ color: var(--cyan); font-size: 22px; letter-spacing: 2px; }}
  header p  {{ color: var(--dim); font-size: 12px; margin-top: 4px; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 12px; padding: 20px 32px; background: var(--bg2); border-bottom: 1px solid var(--border); }}
  .stat {{ background: var(--bg3); border: 1px solid var(--border); border-radius: 6px; padding: 10px 18px; min-width: 110px; }}
  .stat .val {{ font-size: 22px; font-weight: 700; color: var(--cyan); }}
  .stat .lbl {{ font-size: 11px; color: var(--dim); margin-top: 2px; }}
  .clouds {{ padding: 12px 32px; display: flex; gap: 8px; flex-wrap: wrap; border-bottom: 1px solid var(--border); }}
  .cloud-badge {{ background: #1a2a3a; border: 1px solid #2a4a6a; color: #4fc3f7; padding: 3px 10px; border-radius: 12px; font-size: 12px; }}
  .toolbar {{ padding: 12px 32px; background: var(--bg2); display: flex; gap: 10px; flex-wrap: wrap; align-items: center; border-bottom: 1px solid var(--border); }}
  .toolbar input {{ background: var(--bg3); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 4px; font-family: inherit; font-size: 13px; width: 280px; }}
  .toolbar select {{ background: var(--bg3); border: 1px solid var(--border); color: var(--text); padding: 6px 10px; border-radius: 4px; font-family: inherit; font-size: 13px; }}
  .count {{ color: var(--dim); font-size: 12px; margin-left: auto; }}
  .tbl-wrap {{ overflow-x: auto; padding: 0 32px 32px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
  thead th {{ background: var(--bg3); color: var(--cyan); padding: 8px 10px; text-align: left; border-bottom: 2px solid var(--border); white-space: nowrap; cursor: pointer; user-select: none; }}
  thead th:hover {{ background: #1e1e3a; }}
  tbody tr {{ border-bottom: 1px solid var(--border); transition: background .1s; }}
  tbody tr:hover {{ background: var(--bg2); }}
  td {{ padding: 6px 10px; vertical-align: top; white-space: nowrap; }}
  td.sub {{ color: var(--sub); font-weight: 600; }}
  td.dim {{ color: var(--dim); }}
  .hidden {{ display: none !important; }}
  footer {{ text-align: center; color: var(--dim); padding: 20px; font-size: 12px; border-top: 1px solid var(--border); }}
</style>
</head>
<body>
<header>
  <h1>⬡ ODNSHuntX v1.0 — Subdomain Discovery Report</h1>
  <p>Domain: <strong style="color:#fff">{domain}</strong> &nbsp;·&nbsp; Generated: {now_str()} &nbsp;·&nbsp; DNS: {', '.join(meta.get('dns_servers',[]))} &nbsp;·&nbsp; owlsec.org</p>
</header>
<div class="stats">
  <div class="stat"><div class="val">{meta['total']}</div><div class="lbl">Subdomains</div></div>
  <div class="stat"><div class="val" style="color:#4caf50">{meta['secure']}</div><div class="lbl">DNSSEC Secure</div></div>
  <div class="stat"><div class="val" style="color:#ff9800">{meta['insecure']}</div><div class="lbl">DNSSEC Insecure</div></div>
  <div class="stat"><div class="val" style="color:#ff7043">{meta['wildcards']}</div><div class="lbl">Wildcards</div></div>
  <div class="stat"><div class="val" style="color:#4fc3f7">{meta['with_http']}</div><div class="lbl">HTTP Probed</div></div>
  <div class="stat"><div class="val" style="color:#ce93d8">{len(clouds)}</div><div class="lbl">Cloud Providers</div></div>
</div>
{'<div class="clouds">' + cloud_rows + '</div>' if clouds else ''}
<div class="toolbar">
  <input type="text" id="search" placeholder="Filter subdomains…" oninput="filterTable()">
  <select id="dns-filter" onchange="filterTable()">
    <option value="">All DNSSEC</option>
    <option value="SECURE">SECURE</option>
    <option value="INSECURE">INSECURE</option>
    <option value="WILDCARD">WILDCARD</option>
    <option value="TIMEOUT">TIMEOUT</option>
    <option value="N/A">N/A</option>
  </select>
  <select id="http-filter" onchange="filterTable()">
    <option value="">All HTTP</option>
    <option value="2">2xx OK</option>
    <option value="3">3xx Redirect</option>
    <option value="4">4xx Error</option>
    <option value="—">No HTTP</option>
  </select>
  <span class="count" id="row-count">{len(results)} results</span>
</div>
<div class="tbl-wrap">
<table id="restable">
  <thead>
    <tr>
      <th onclick="sortTable(0)">Subdomain ↕</th>
      <th onclick="sortTable(1)">IPv4 ↕</th>
      <th onclick="sortTable(2)">IPv6</th>
      <th onclick="sortTable(3)">TTL ↕</th>
      <th onclick="sortTable(4)">DNSSEC ↕</th>
      <th onclick="sortTable(5)">HTTP ↕</th>
      <th>Title</th>
      <th onclick="sortTable(7)">Cloud ↕</th>
      <th>CNAME</th>
      <th>Ports</th>
    </tr>
  </thead>
  <tbody id="restbody">
{rows_html}
  </tbody>
</table>
</div>
<footer>ODNSHuntX v1.0 &nbsp;·&nbsp; khaled.s.haddad &nbsp;·&nbsp; owlsec.org &nbsp;·&nbsp; AUTHORISED SECURITY TESTING USE ONLY</footer>
<script>
let sortDir = {{}};
function sortTable(col) {{
  const tb = document.getElementById('restbody');
  const rows = Array.from(tb.rows).filter(r => !r.classList.contains('hidden'));
  const asc = sortDir[col] = !sortDir[col];
  rows.sort((a, b) => {{
    let av = a.cells[col]?.innerText || '';
    let bv = b.cells[col]?.innerText || '';
    let an = parseFloat(av), bn = parseFloat(bv);
    if (!isNaN(an) && !isNaN(bn)) return asc ? an-bn : bn-an;
    return asc ? av.localeCompare(bv) : bv.localeCompare(av);
  }});
  rows.forEach(r => tb.appendChild(r));
}}
function filterTable() {{
  const q   = document.getElementById('search').value.toLowerCase();
  const dns = document.getElementById('dns-filter').value;
  const hf  = document.getElementById('http-filter').value;
  const rows = document.getElementById('restbody').rows;
  let visible = 0;
  for (let r of rows) {{
    const sub  = r.cells[0]?.innerText.toLowerCase() || '';
    const dval = r.cells[4]?.innerText || '';
    const hval = r.cells[5]?.innerText || '';
    let show = true;
    if (q   && !sub.includes(q))              show = false;
    if (dns && !dval.startsWith(dns))          show = false;
    if (hf  && hf !== '—' && !hval.startsWith(hf)) show = false;
    if (hf === '—' && hval !== '—')            show = false;
    r.classList.toggle('hidden', !show);
    if (show) visible++;
  }}
  document.getElementById('row-count').textContent = visible + ' results';
}}
</script>
</body>
</html>"""
    Path(path).write_text(html, encoding="utf-8")
