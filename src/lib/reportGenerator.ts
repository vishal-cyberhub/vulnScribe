/* eslint-disable @typescript-eslint/no-explicit-any */

export interface ReportNmapFinding {
  host: string;
  port: number;
  protocol: string;
  service: string;
  product: string | null;
  version: string | null;
  cpe: string[];
  scriptOutputs: { id: string; output: string }[];
  cves?: CveEntry[];
}

export interface CveEntry {
  id: string;
  description: string;
  cvssScore: number | null;
  cvssVersion: string;
  severity: string;
  published: string;
  url: string;
}

export interface ReportSqliFinding {
  parameter: string;
  technique: string;
  payload: string;
  evidence: string;
  severity: 'High' | 'Medium' | 'Low';
  responseTime?: number;
}

export interface ReportSqliResult {
  targetUrl: string;
  scannedAt: string;
  totalTests: number;
  findings: ReportSqliFinding[];
}

const PORT_ATTACKS: Record<number, string[]> = {
  21: ['FTP anonymous login', 'Credential brute-force'],
  22: ['SSH brute-force', 'Weak key exploitation'],
  80: ['SQL injection', 'XSS', 'Directory traversal'],
  443: ['SSL/TLS downgrade', 'Heartbleed'],
  445: ['EternalBlue (MS17-010)', 'SMB relay attack'],
  3306: ['MySQL brute-force', 'UDF privilege escalation'],
  3389: ['RDP brute-force', 'BlueKeep (CVE-2019-0708)'],
  6379: ['Redis unauthenticated RCE'],
};

function cvssColor(score: number | null): string {
  if (score === null) return '#64748b';
  if (score >= 9.0) return '#a855f7';
  if (score >= 7.0) return '#ef4444';
  if (score >= 4.0) return '#f59e0b';
  return '#22c55e';
}

function severityColor(sev: string): string {
  const s = sev.toLowerCase();
  if (s === 'critical') return '#a855f7';
  if (s === 'high') return '#ef4444';
  if (s === 'medium') return '#f59e0b';
  if (s === 'low') return '#22c55e';
  return '#64748b';
}

export function generateHtmlReport(
  nmapFindings: ReportNmapFinding[],
  sqliResult: ReportSqliResult | null,
  nmapFileName?: string
): string {
  const now = new Date();
  const dateStr = now.toLocaleString('en-IN', { dateStyle: 'long', timeStyle: 'short' });
  const timestamp = now.toISOString().replace(/[:.]/g, '-').slice(0, 19);

  const hasNmap = nmapFindings.length > 0;
  const hasSqli = sqliResult !== null && sqliResult.findings.length > 0;
  const totalCves = nmapFindings.reduce((acc, f) => acc + (f.cves?.length ?? 0), 0);

  // ── Summary stats
  const highSeverityCves = nmapFindings.flatMap(f => f.cves ?? []).filter(c => (c.cvssScore ?? 0) >= 7.0).length;
  const sqliHigh = sqliResult?.findings.filter(f => f.severity === 'High').length ?? 0;

  // ── Nmap rows
  const nmapRows = nmapFindings.map(f => {
    const attacks = PORT_ATTACKS[f.port]?.map(a => `<span class="badge badge-attack">${a}</span>`).join('') || '<span class="muted">—</span>';
    const cpeList = f.cpe.length > 0 ? f.cpe.map(c => `<code class="cpe">${c.replace('cpe:/', '')}</code>`).join('<br>') : '<span class="muted">—</span>';
    const cveList = (f.cves && f.cves.length > 0)
      ? f.cves.map(cv => `<a href="${cv.url}" target="_blank" class="cve-badge" style="border-color:${cvssColor(cv.cvssScore)};color:${cvssColor(cv.cvssScore)}">${cv.id} ${cv.cvssScore !== null ? `(${cv.cvssScore})` : ''}</a>`).join(' ')
      : '<span class="muted">—</span>';
    const scripts = f.scriptOutputs.length > 0
      ? `<details><summary>${f.scriptOutputs.length} script(s)</summary>${f.scriptOutputs.map(s => `<pre>${s.id}: ${s.output}</pre>`).join('')}</details>`
      : '';
    return `
      <tr>
        <td class="mono">${f.host}</td>
        <td><span class="badge badge-port">${f.port}/${f.protocol}</span></td>
        <td>${f.service}</td>
        <td>${f.product ?? '<span class="muted">—</span>'}</td>
        <td>${f.version ?? '<span class="muted">—</span>'}</td>
        <td>${cpeList}</td>
        <td>${attacks}</td>
        <td>${cveList}</td>
        <td>${scripts}</td>
      </tr>`;
  }).join('');

  // ── SQLi rows
  const sqliRows = (sqliResult?.findings ?? []).map(f => {
    const sevColor = f.severity === 'High' ? '#ef4444' : f.severity === 'Medium' ? '#f59e0b' : '#22c55e';
    return `
      <tr>
        <td><span class="badge" style="background:${sevColor}22;color:${sevColor};border-color:${sevColor}55">${f.severity}</span></td>
        <td class="mono">${f.parameter}</td>
        <td>${f.technique}</td>
        <td><code class="payload">${f.payload.replace(/</g, '&lt;')}</code></td>
        <td class="mono small">${f.evidence.replace(/</g, '&lt;')}</td>
        <td class="mono">${f.responseTime !== undefined ? `${f.responseTime}ms` : '—'}</td>
      </tr>`;
  }).join('');

  // suppress unused warning
  void hasSqli;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VulnScribe Report — ${timestamp}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Segoe UI', system-ui, sans-serif; background: #09090b; color: #e2e8f0; font-size: 13px; line-height: 1.5; }

    /* ── Print / PDF styles ── */
    @media print {
      body { background: #fff !important; color: #111 !important; font-size: 11px; }
      .pdf-toolbar { display: none !important; }
      .page-break { page-break-before: always; }
      table { page-break-inside: auto; }
      tr { page-break-inside: avoid; }
      .report-header { background: #f8fafc !important; border-color: #e2e8f0 !important; }
      .report-title { color: #0f172a !important; }
      .report-subtitle { color: #64748b !important; }
      .meta-item { background: #f1f5f9 !important; border-color: #e2e8f0 !important; }
      .meta-label { color: #64748b !important; }
      .meta-value { color: #0f172a !important; }
      .stat-card { background: #f8fafc !important; border-color: #e2e8f0 !important; }
      .stat-label { color: #64748b !important; }
      .section { background: #fff !important; border-color: #e2e8f0 !important; }
      .section-header { background: #f8fafc !important; border-color: #e2e8f0 !important; }
      .section-title { color: #0f172a !important; }
      th { background: #f1f5f9 !important; color: #475569 !important; border-color: #e2e8f0 !important; }
      td { border-color: #f1f5f9 !important; color: #1e293b !important; }
      .mono { color: #0f172a !important; }
      .muted { color: #94a3b8 !important; }
      .badge-port { background: #eff6ff !important; color: #3b82f6 !important; border-color: #93c5fd !important; }
      .badge-attack { background: #fff1f2 !important; color: #e11d48 !important; border-color: #fecdd3 !important; }
      .cpe { background: #f1f5f9 !important; color: #475569 !important; border-color: #e2e8f0 !important; }
      .payload { background: #fff1f2 !important; color: #be123c !important; border-color: #fecdd3 !important; }
      .report-footer { color: #94a3b8 !important; border-color: #e2e8f0 !important; }
      details pre { background: #f8fafc !important; border-color: #e2e8f0 !important; color: #475569 !important; }
      a { color: inherit !important; }
    }

    /* ── Screen styles ── */
    .container { max-width: 1400px; margin: 0 auto; padding: 32px 24px 100px; }

    /* PDF toolbar */
    .pdf-toolbar {
      position: fixed; bottom: 24px; right: 24px; z-index: 999;
      display: flex; gap: 10px; align-items: center;
    }
    .btn-pdf {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 12px 22px; border-radius: 10px; font-size: 14px; font-weight: 700;
      cursor: pointer; border: none; font-family: inherit;
      background: linear-gradient(135deg, #10b981, #06b6d4);
      color: #fff; box-shadow: 0 4px 24px rgba(16,185,129,0.35);
      transition: transform 0.15s, box-shadow 0.15s;
    }
    .btn-pdf:hover { transform: translateY(-2px); box-shadow: 0 8px 32px rgba(16,185,129,0.45); }
    .btn-pdf:active { transform: translateY(0); }
    .btn-pdf svg { width: 18px; height: 18px; }
    .btn-html {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 12px 18px; border-radius: 10px; font-size: 13px; font-weight: 600;
      cursor: pointer; border: 1px solid #334155; font-family: inherit;
      background: #1e293b; color: #94a3b8;
      transition: background 0.15s, color 0.15s;
    }
    .btn-html:hover { background: #334155; color: #e2e8f0; }

    /* Header */
    .report-header { background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%); border: 1px solid #334155; border-radius: 12px; padding: 32px; margin-bottom: 24px; position: relative; overflow: hidden; }
    .report-header::before { content: ''; position: absolute; top: 0; left: 0; right: 0; height: 3px; background: linear-gradient(90deg, #10b981, #06b6d4, #10b981); }
    .report-title { font-size: 28px; font-weight: 800; color: #fff; letter-spacing: -0.5px; }
    .report-subtitle { color: #64748b; font-size: 13px; margin-top: 4px; }
    .report-meta { display: flex; gap: 24px; margin-top: 20px; flex-wrap: wrap; }
    .meta-item { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 10px 16px; }
    .meta-label { color: #64748b; font-size: 10px; text-transform: uppercase; letter-spacing: 0.8px; }
    .meta-value { color: #e2e8f0; font-weight: 600; font-size: 14px; margin-top: 2px; }

    /* Stats */
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }
    .stat-card { background: #18181b; border: 1px solid #27272a; border-radius: 10px; padding: 16px 20px; }
    .stat-value { font-size: 28px; font-weight: 800; }
    .stat-label { color: #71717a; font-size: 11px; margin-top: 2px; }

    /* Sections */
    .section { background: #18181b; border: 1px solid #27272a; border-radius: 12px; margin-bottom: 24px; overflow: hidden; }
    .section-header { background: #09090b; padding: 14px 20px; border-bottom: 1px solid #27272a; display: flex; align-items: center; gap: 10px; }
    .section-title { font-size: 15px; font-weight: 700; color: #fff; }
    .section-badge { font-size: 10px; font-family: monospace; padding: 2px 8px; border-radius: 20px; border: 1px solid; }

    /* Tables */
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    th { background: #09090b; color: #71717a; font-size: 10px; text-transform: uppercase; letter-spacing: 0.6px; padding: 10px 14px; text-align: left; border-bottom: 1px solid #27272a; white-space: nowrap; }
    td { padding: 10px 14px; border-bottom: 1px solid #1c1c1f; vertical-align: top; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #1c1c1f; }

    /* Badges */
    .badge { display: inline-flex; align-items: center; font-size: 10px; font-family: monospace; padding: 2px 7px; border-radius: 4px; border: 1px solid; font-weight: 700; margin: 1px; }
    .badge-port { background: #0e4f6033; color: #22d3ee; border-color: #22d3ee44; }
    .badge-attack { background: #4c0a1733; color: #fca5a5; border-color: #f87171; font-weight: 400; font-size: 9px; display: inline-block; }
    .cve-badge { display: inline-flex; font-size: 9px; font-family: monospace; padding: 1px 6px; border-radius: 4px; border: 1px solid; text-decoration: none; margin: 1px; }
    .cpe { font-size: 9px; background: #27272a; color: #94a3b8; padding: 1px 5px; border-radius: 3px; border: 1px solid #3f3f46; word-break: break-all; }
    .payload { font-size: 10px; background: #1e0a0a; color: #fca5a5; padding: 2px 6px; border-radius: 3px; border: 1px solid #4c1515; word-break: break-all; }
    .muted { color: #3f3f46; font-family: monospace; font-size: 10px; }
    .mono { font-family: 'Consolas', monospace; font-size: 11px; }
    .small { font-size: 10px; }

    /* Details/pre */
    details summary { cursor: pointer; color: #22d3ee; font-size: 11px; }
    details pre { margin-top: 6px; background: #09090b; border: 1px solid #27272a; border-radius: 6px; padding: 8px; font-size: 10px; white-space: pre-wrap; color: #94a3b8; max-height: 100px; overflow-y: auto; }

    /* Footer */
    .report-footer { text-align: center; color: #3f3f46; font-size: 11px; padding: 24px 0; border-top: 1px solid #27272a; margin-top: 24px; }

    /* No-vuln state */
    .no-vuln { padding: 40px; text-align: center; color: #71717a; }
    .no-vuln-icon { font-size: 36px; margin-bottom: 8px; }
  </style>
</head>
<body>

<!-- Floating PDF Toolbar -->
<div class="pdf-toolbar">
  <button class="btn-html" onclick="saveHtml()" title="Download as HTML file">
    <svg fill="none" stroke="currentColor" viewBox="0 0 24 24" width="16" height="16"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4"/></svg>
    HTML
  </button>
  <button class="btn-pdf" onclick="window.print()" title="Save as PDF — in print dialog select Destination: Save as PDF">
    <svg fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/></svg>
    Save as PDF
  </button>
</div>

<div class="container">

  <!-- Header -->
  <div class="report-header">
    <div class="report-title">🔍 VulnScribe Security Report</div>
    <div class="report-subtitle">Automated vulnerability assessment report — for authorised use only</div>
    <div class="report-meta">
      <div class="meta-item">
        <div class="meta-label">Generated</div>
        <div class="meta-value">${dateStr}</div>
      </div>
      ${nmapFileName ? `<div class="meta-item"><div class="meta-label">Nmap File</div><div class="meta-value">${nmapFileName}</div></div>` : ''}
      ${sqliResult ? `<div class="meta-item"><div class="meta-label">SQLi Target</div><div class="meta-value">${sqliResult.targetUrl}</div></div>` : ''}
    </div>
  </div>

  <!-- Stats -->
  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-value" style="color:#22d3ee">${nmapFindings.length}</div>
      <div class="stat-label">Open Ports Found</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:#ef4444">${totalCves}</div>
      <div class="stat-label">CVEs Identified</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:#a855f7">${highSeverityCves}</div>
      <div class="stat-label">High/Critical CVEs</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:#f59e0b">${sqliResult?.findings.length ?? 0}</div>
      <div class="stat-label">SQLi Vulnerabilities</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:#ef4444">${sqliHigh}</div>
      <div class="stat-label">High Severity SQLi</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:#71717a">${sqliResult?.totalTests ?? 0}</div>
      <div class="stat-label">SQLi Tests Run</div>
    </div>
  </div>

  <!-- Nmap Section -->
  ${hasNmap ? `
  <div class="section">
    <div class="section-header">
      <div class="section-title">Nmap — Open Ports &amp; Services</div>
      <span class="section-badge" style="color:#22d3ee;border-color:#22d3ee44;background:#0e4f6022">${nmapFindings.length} ports</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Host IP</th><th>Port/Proto</th><th>Service</th><th>Product</th>
            <th>Version</th><th>CPEs</th><th>Attack Vectors</th><th>CVEs</th><th>Scripts</th>
          </tr>
        </thead>
        <tbody>${nmapRows}</tbody>
      </table>
    </div>
  </div>` : ''}

  <!-- SQLi Section -->
  ${sqliResult ? `
  <div class="section page-break">
    <div class="section-header">
      <div class="section-title">SQL Injection Scanner Results</div>
      <span class="section-badge" style="color:${sqliResult.findings.length > 0 ? '#ef4444' : '#22c55e'};border-color:${sqliResult.findings.length > 0 ? '#ef444444' : '#22c55e44'};background:${sqliResult.findings.length > 0 ? '#1e0a0a' : '#0a1e0a'}">
        ${sqliResult.findings.length > 0 ? `${sqliResult.findings.length} vulnerabilities` : 'Clean'}
      </span>
      <span class="muted mono" style="margin-left:auto;font-size:11px">${sqliResult.totalTests} tests · ${new Date(sqliResult.scannedAt).toLocaleTimeString()}</span>
    </div>
    ${sqliResult.findings.length === 0 ? `
    <div class="no-vuln">
      <div class="no-vuln-icon">✅</div>
      <div>No SQL injection vulnerabilities detected across ${sqliResult.totalTests} tests.</div>
    </div>` : `
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Severity</th><th>Parameter</th><th>Technique</th><th>Payload</th><th>Evidence</th><th>Response Time</th></tr>
        </thead>
        <tbody>${sqliRows}</tbody>
      </table>
    </div>`}
  </div>` : ''}

  <!-- Disclaimer -->
  <div class="section">
    <div class="section-header"><div class="section-title">⚠️ Disclaimer</div></div>
    <div style="padding:16px 20px;color:#71717a;font-size:12px;line-height:1.7">
      This report was generated by VulnScribe for educational and authorised security assessment purposes only.
      The findings are based on automated scanning and may include false positives. Always validate findings manually.
      Unauthorised use of this tool or its findings against systems you do not own is illegal.
      CVE data sourced from the National Vulnerability Database (NVD) — NIST.
    </div>
  </div>

  <div class="report-footer">VulnScribe — CS Project &nbsp;·&nbsp; Generated ${dateStr}</div>
</div>

<script>
  function saveHtml() {
    const blob = new Blob([document.documentElement.outerHTML], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vulnscribe-report-${timestamp}.html';
    a.click();
    URL.revokeObjectURL(url);
  }
</script>
</body>
</html>`;
}
