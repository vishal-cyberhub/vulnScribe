'use client';
/* eslint-disable @typescript-eslint/no-explicit-any */

import React, { useState, useEffect, useCallback } from 'react';
import { generateHtmlReport } from '@/lib/reportGenerator';
import { saveScan, loadHistory, deleteScan, clearHistory, SavedScan } from '@/lib/scanHistory';

// ─────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────
interface NmapFinding {
  host: string;
  port: number;
  protocol: string;
  service: string;
  product: string | null;
  version: string | null;
  extraInfo: string | null;
  cpe: string[];
  scriptOutputs: { id: string; output: string }[];
  cves?: CveEntry[];
}

interface CveEntry {
  id: string;
  description: string;
  cvssScore: number | null;
  cvssVersion: string;
  severity: string;
  published: string;
  url: string;
}

interface SqliFinding {
  url: string;
  parameter: string;
  method: string;
  payload: string;
  technique: string;
  evidence: string;
  severity: 'High' | 'Medium' | 'Low';
  responseTime?: number;
}

interface SqliScanResult {
  targetUrl: string;
  scannedAt: string;
  totalTests: number;
  findings: SqliFinding[];
}

// ─────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────
const PORT_ATTACKS: Record<number, string[]> = {
  21: ['FTP anonymous login', 'Credential brute-force', 'FTP bounce attack'],
  22: ['SSH brute-force', 'Weak key exploitation', 'User enumeration'],
  23: ['Cleartext credential sniffing', 'MITM attack', 'Brute-force login'],
  25: ['SMTP open relay abuse', 'Email spoofing', 'User enumeration (VRFY/EXPN)'],
  53: ['DNS zone transfer', 'DNS cache poisoning', 'DNS amplification DDoS'],
  69: ['TFTP unauthenticated file read/write'],
  79: ['Finger user enumeration'],
  80: ['SQL injection', 'XSS', 'Directory traversal', 'HTTP verb tampering'],
  110: ['POP3 cleartext credentials', 'Brute-force login'],
  111: ['RPC portmapper enumeration', 'NFS mount exploitation'],
  135: ['MSRPC endpoint enumeration', 'DCOM exploitation'],
  137: ['NetBIOS name enumeration'],
  138: ['NetBIOS datagram sniffing'],
  139: ['NetBIOS session hijacking', 'SMB enumeration'],
  143: ['IMAP cleartext credentials', 'Brute-force login'],
  161: ['SNMP community string brute-force', 'MIB data leakage'],
  389: ['LDAP anonymous bind', 'LDAP injection', 'User/group enumeration'],
  443: ['SSL/TLS downgrade (POODLE/BEAST)', 'Heartbleed', 'HTTPS injection'],
  445: ['EternalBlue (MS17-010)', 'SMB relay attack', 'Pass-the-Hash'],
  512: ['rexec unauthenticated execution'],
  513: ['rlogin trust exploitation'],
  514: ['rsh unauthenticated command execution'],
  873: ['rsync unauthenticated file access'],
  993: ['IMAP/SSL brute-force'],
  995: ['POP3/SSL brute-force'],
  1433: ['MSSQL xp_cmdshell RCE', 'Credential brute-force', 'SA account abuse'],
  1521: ['Oracle TNS poisoning', 'Default credential login', 'SID enumeration'],
  2049: ['NFS unauthenticated mount', 'File permission bypass'],
  2181: ['ZooKeeper unauthenticated access', 'Data enumeration'],
  3000: ['Web app default credential', 'API endpoint enumeration'],
  3306: ['MySQL brute-force', 'UDF privilege escalation', 'File read via LOAD DATA'],
  3389: ['RDP brute-force', 'BlueKeep (CVE-2019-0708)', 'DejaBlue'],
  4444: ['Metasploit listener (backdoor indicator)'],
  5000: ['Docker API unauthenticated RCE', 'Flask debug mode RCE'],
  5432: ['PostgreSQL brute-force', 'COPY TO/FROM PROGRAM RCE'],
  5900: ['VNC unauthenticated access', 'VNC password brute-force'],
  5985: ['WinRM lateral movement', 'Evil-WinRM shell'],
  6379: ['Redis unauthenticated RCE', 'Config overwrite (cron/SSH key)'],
  7070: ['Real Media / AJP request smuggling'],
  8080: ['HTTP proxy open relay', 'Web app enumeration', 'AJP Ghostcat (if Tomcat)'],
  8443: ['HTTPS admin panel brute-force', 'Self-signed cert MITM'],
  8888: ['Jupyter Notebook unauthenticated RCE'],
  9200: ['Elasticsearch unauthenticated data access', 'Index enumeration'],
  9300: ['Elasticsearch node communication exploitation'],
  27017: ['MongoDB unauthenticated access', 'Data exfiltration'],
  27018: ['MongoDB shard unauthenticated access'],
  50000: ['IBM DB2 brute-force', 'SAP dispatcher exploitation'],
};

// ─────────────────────────────────────────────
// Helper components
// ─────────────────────────────────────────────
function SeverityBadge({ severity }: { severity: 'High' | 'Medium' | 'Low' }) {
  const styles = {
    High: 'bg-rose-500/10 text-rose-300 border-rose-500/30',
    Medium: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    Low: 'bg-sky-500/10 text-sky-300 border-sky-500/30',
  };
  return (
    <span className={`inline-flex items-center gap-1 text-[10px] font-mono font-bold px-2 py-0.5 rounded border uppercase tracking-wide ${styles[severity]}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${severity === 'High' ? 'bg-rose-400' : severity === 'Medium' ? 'bg-amber-400' : 'bg-sky-400'}`} />
      {severity}
    </span>
  );
}

function CvssBadge({ score, severity }: { score: number | null; severity: string }) {
  const color =
    score === null ? 'text-slate-500 border-slate-700 bg-slate-800/30'
    : score >= 9.0 ? 'text-purple-300 border-purple-500/30 bg-purple-500/10'
    : score >= 7.0 ? 'text-rose-300 border-rose-500/30 bg-rose-500/10'
    : score >= 4.0 ? 'text-amber-300 border-amber-500/30 bg-amber-500/10'
    : 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10';

  return (
    <span className={`inline-flex items-center gap-1 text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${color}`}>
      {score !== null ? score.toFixed(1) : 'N/A'} <span className="opacity-70">{severity}</span>
    </span>
  );
}

function Spinner({ small }: { small?: boolean }) {
  const sz = small ? 'h-3.5 w-3.5' : 'h-4 w-4';
  return (
    <svg className={`animate-spin ${sz}`} fill="none" viewBox="0 0 24 24">
      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
    </svg>
  );
}

// ─────────────────────────────────────────────
// Main Component
// ─────────────────────────────────────────────
export default function Home() {
  const [activeTab, setActiveTab] = useState<'nmap' | 'sqli' | 'history'>('nmap');

  // ── Nmap state ──
  const [nmapFile, setNmapFile] = useState<File | null>(null);
  const [nmapLoading, setNmapLoading] = useState(false);
  const [nmapFindings, setNmapFindings] = useState<NmapFinding[]>([]);
  const [nmapError, setNmapError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  // ── CVE state ──
  const [cveLoading, setCveLoading] = useState(false);
  const [cveError, setCveError] = useState<string | null>(null);
  const [expandedCve, setExpandedCve] = useState<string | null>(null); // cve id

  // ── SQLi state ──
  const [sqliUrl, setSqliUrl] = useState('');
  const [sqliLoading, setSqliLoading] = useState(false);
  const [sqliResult, setSqliResult] = useState<SqliScanResult | null>(null);
  const [sqliError, setSqliError] = useState<string | null>(null);
  const [sqliProgress, setSqliProgress] = useState('');

  // ── History state ──
  const [history, setHistory] = useState<SavedScan[]>([]);

  useEffect(() => {
    setHistory(loadHistory());
  }, []);

  const refreshHistory = useCallback(() => setHistory(loadHistory()), []);

  // ─────────────── CVE Lookup ───────────────
  const fetchCves = useCallback(async (findings: NmapFinding[]) => {
    const allCpes = [...new Set(findings.flatMap(f => f.cpe))].filter(Boolean);
    if (allCpes.length === 0) return findings;

    setCveLoading(true);
    setCveError(null);

    try {
      const res = await fetch('/api/cve-lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cpes: allCpes }),
      });
      const cveMap: Record<string, CveEntry[]> = await res.json();
      if (!res.ok) throw new Error((cveMap as any).error || 'CVE lookup failed');

      return findings.map(f => ({
        ...f,
        cves: f.cpe.flatMap(cpe => cveMap[cpe] ?? []),
      }));
    } catch (err: any) {
      setCveError(err?.message || 'Could not fetch CVE data from NVD.');
      return findings;
    } finally {
      setCveLoading(false);
    }
  }, []);

  // ─────────────── Export Report ───────────────
  const handleExport = useCallback(() => {
    let html = '';
    if (activeTab === 'nmap' && nmapFindings.length > 0) {
      html = generateHtmlReport(nmapFindings, null, nmapFile?.name || 'Nmap Scan');
    } else if (activeTab === 'sqli' && sqliResult) {
      html = generateHtmlReport([], sqliResult);
    } else {
      return; // Nothing to export on history tab or if empty
    }
    
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    window.open(url, '_blank');
  }, [activeTab, nmapFindings, sqliResult, nmapFile]);

  const showExportButton = 
    (activeTab === 'nmap' && nmapFindings.length > 0) || 
    (activeTab === 'sqli' && sqliResult !== null);

  // ─────────────── Nmap handlers ───────────────
  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault(); e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') setDragActive(true);
    else if (e.type === 'dragleave') setDragActive(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault(); e.stopPropagation(); setDragActive(false);
    if (e.dataTransfer.files?.[0]) {
      const f = e.dataTransfer.files[0];
      if (f.name.endsWith('.xml')) { setNmapFile(f); setNmapError(null); }
      else setNmapError('Only Nmap XML files (.xml) are accepted.');
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files?.[0]) {
      const f = e.target.files[0];
      if (f.name.endsWith('.xml')) { setNmapFile(f); setNmapError(null); }
      else setNmapError('Only Nmap XML files (.xml) are accepted.');
    }
  };

  const handleNmapSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nmapFile) { setNmapError('Please select an Nmap XML file to upload.'); return; }
    setNmapLoading(true); setNmapError(null); setNmapFindings([]); setCveError(null);

    const formData = new FormData();
    formData.append('file', nmapFile);

    try {
      const res = await fetch('/api/parse-scan', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to parse the XML scan.');

      // Set base findings first for immediate display
      setNmapFindings(data);

      // Then enrich with CVEs in background
      const enriched = await fetchCves(data);
      setNmapFindings(enriched);

      // Save to history
      saveScan('nmap', nmapFile.name, enriched.length, enriched);
      refreshHistory();
    } catch (err: any) {
      setNmapError(err?.message || 'Something went wrong while uploading or parsing.');
    } finally {
      setNmapLoading(false);
    }
  };

  // ─────────────── SQLi handlers ───────────────
  const handleSqliScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sqliUrl.trim()) { setSqliError('Please enter a target URL.'); return; }
    setSqliLoading(true); setSqliError(null); setSqliResult(null);
    setSqliProgress('Initialising scan…');

    const msgs = [
      'Sending error-based payloads…',
      'Trying boolean-based detection…',
      'Testing time-based blind payloads…',
      'Analysing responses…',
      'Deduplicating findings…',
    ];
    let idx = 0;
    const timer = setInterval(() => { idx = (idx + 1) % msgs.length; setSqliProgress(msgs[idx]); }, 3000);

    try {
      const res = await fetch('/api/sqli-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: sqliUrl }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Scan failed.');
      setSqliResult(data);

      // Save to history
      saveScan('sqli', sqliUrl, data.findings.length, data);
      refreshHistory();
    } catch (err: any) {
      setSqliError(err?.message || 'Something went wrong during the scan.');
    } finally {
      clearInterval(timer); setSqliLoading(false); setSqliProgress('');
    }
  };

  // ─────────────── History handlers ───────────────
  const loadScanFromHistory = (scan: SavedScan) => {
    if (scan.type === 'nmap') {
      setNmapFindings(scan.data);
      setNmapFile(null);
      setActiveTab('nmap');
    } else {
      setSqliResult(scan.data);
      setSqliUrl(scan.label);
      setActiveTab('sqli');
    }
  };

  const handleDeleteScan = (id: string) => {
    deleteScan(id);
    refreshHistory();
  };

  const handleClearAll = () => {
    clearHistory();
    refreshHistory();
  };

  // ─────────────────────────────────────────────
  // RENDER
  // ─────────────────────────────────────────────
  return (
    <div className="min-h-screen bg-zinc-950 text-slate-100 flex flex-col font-sans">

      {/* ── Header ── */}
      <header className="border-b border-zinc-800 bg-zinc-900/50 backdrop-blur px-6 py-4 flex items-center justify-between">
        <div className="flex items-center">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/vulnscribe_logo.svg" alt="VulnScribe" className="h-10 w-auto" />
        </div>

        {/* Export button */}
        {showExportButton && (
          <button
            onClick={handleExport}
            className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold bg-zinc-800 text-slate-200 border border-zinc-700 hover:bg-zinc-700 hover:border-zinc-600 transition-all group"
          >
            <svg className="w-4 h-4 text-emerald-400 group-hover:scale-110 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
            </svg>
            Export Report
          </button>
        )}
      </header>

      {/* ── Tab Bar ── */}
      <div className="border-b border-zinc-800 bg-zinc-900/30 px-6">
        <div className="flex gap-0 max-w-7xl mx-auto">
          {/* Nmap tab */}
          <button
            onClick={() => setActiveTab('nmap')}
            className={`px-5 py-3.5 text-sm font-medium border-b-2 transition-all flex items-center gap-2 ${activeTab === 'nmap' ? 'border-emerald-500 text-emerald-400' : 'border-transparent text-slate-500 hover:text-slate-300 hover:border-zinc-600'}`}
          >
            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" />
            </svg>
            Nmap Scan Analyzer
            {nmapFindings.length > 0 && (
              <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/20 font-mono">{nmapFindings.length}</span>
            )}
          </button>

          {/* SQLi tab */}
          <button
            onClick={() => setActiveTab('sqli')}
            className={`px-5 py-3.5 text-sm font-medium border-b-2 transition-all flex items-center gap-2 ${activeTab === 'sqli' ? 'border-rose-500 text-rose-400' : 'border-transparent text-slate-500 hover:text-slate-300 hover:border-zinc-600'}`}
          >
            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4" />
            </svg>
            SQLi Scanner
            {sqliResult && sqliResult.findings.length > 0 && (
              <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-rose-500/15 text-rose-400 border border-rose-500/20 font-mono">{sqliResult.findings.length}</span>
            )}
          </button>

          {/* History tab */}
          <button
            onClick={() => { setActiveTab('history'); refreshHistory(); }}
            className={`px-5 py-3.5 text-sm font-medium border-b-2 transition-all flex items-center gap-2 ${activeTab === 'history' ? 'border-violet-500 text-violet-400' : 'border-transparent text-slate-500 hover:text-slate-300 hover:border-zinc-600'}`}
          >
            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
            History
            {history.length > 0 && (
              <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-violet-500/15 text-violet-400 border border-violet-500/20 font-mono">{history.length}</span>
            )}
          </button>
        </div>
      </div>

      {/* ── Main Content ── */}
      <main className="flex-1 max-w-7xl w-full mx-auto p-6 md:p-8 flex flex-col gap-8">

        {/* ══════════════ NMAP TAB ══════════════ */}
        {activeTab === 'nmap' && (
          <>
            {/* Upload Panel */}
            <section className="bg-zinc-900 border border-zinc-800 rounded-xl p-6 shadow-2xl relative overflow-hidden">
              <div className="absolute top-0 left-0 w-full h-[3px] bg-gradient-to-r from-emerald-500 via-cyan-500 to-emerald-500" />
              <h2 className="text-xl font-bold text-white mb-2">Upload Nmap Scan</h2>
              <p className="text-sm text-slate-400 mb-6">Upload your Nmap XML output file. Open ports, services, CPEs, and real CVEs from NVD will be shown.</p>

              <form onSubmit={handleNmapSubmit} className="space-y-4">
                <div
                  onDragEnter={handleDrag} onDragOver={handleDrag}
                  onDragLeave={handleDrag} onDrop={handleDrop}
                  className={`border-2 border-dashed rounded-lg p-8 flex flex-col items-center justify-center transition-all ${dragActive ? 'border-emerald-500 bg-emerald-950/20' : nmapFile ? 'border-zinc-700 bg-zinc-800/20' : 'border-zinc-800 hover:border-zinc-700 hover:bg-zinc-800/10'}`}
                >
                  <input id="file-upload" type="file" accept=".xml" onChange={handleFileChange} className="hidden" />
                  <div className="w-12 h-12 rounded-full bg-zinc-800/80 flex items-center justify-center text-zinc-400 mb-3 border border-zinc-700">
                    <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
                    </svg>
                  </div>
                  {nmapFile ? (
                    <div className="text-center">
                      <p className="text-sm text-emerald-400 font-semibold font-mono mb-1">{nmapFile.name}</p>
                      <p className="text-xs text-slate-500">{(nmapFile.size / 1024).toFixed(2)} KB</p>
                    </div>
                  ) : (
                    <div className="text-center">
                      <p className="text-sm font-medium text-slate-300">
                        <label htmlFor="file-upload" className="text-emerald-400 hover:text-emerald-300 cursor-pointer underline">Click to upload</label>{' '}or drag and drop
                      </p>
                      <p className="text-xs text-slate-500 mt-1">Nmap XML files (.xml) only</p>
                    </div>
                  )}
                </div>

                {nmapError && (
                  <div className="p-4 bg-rose-950/40 border border-rose-800/50 rounded-lg text-rose-200 text-sm flex items-start gap-3">
                    <svg className="w-5 h-5 text-rose-500 shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                    </svg>
                    <span>{nmapError}</span>
                  </div>
                )}

                <div className="flex justify-end">
                  <button
                    type="submit" disabled={!nmapFile || nmapLoading}
                    className={`px-6 py-2.5 rounded-lg text-sm font-medium transition-all flex items-center gap-2 ${!nmapFile || nmapLoading ? 'bg-zinc-800 text-zinc-500 cursor-not-allowed border border-zinc-700' : 'bg-emerald-500 text-zinc-950 font-bold hover:bg-emerald-400 shadow-[0_0_15px_rgba(16,185,129,0.2)]'}`}
                  >
                    {nmapLoading ? (<><Spinner /><span>Parsing scan…</span></>) : <span>Parse Scan Results</span>}
                  </button>
                </div>
              </form>
            </section>

            {/* CVE loading / error banner */}
            {cveLoading && (
              <div className="flex items-center gap-3 p-3 bg-zinc-900 border border-zinc-800 rounded-lg text-sm text-slate-400">
                <span className="relative flex h-2.5 w-2.5">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-violet-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-violet-500" />
                </span>
                <span className="font-mono text-xs">Fetching CVE data from NVD… (this may take a moment due to API rate limits)</span>
              </div>
            )}
            {cveError && (
              <div className="p-3 bg-amber-950/30 border border-amber-800/40 rounded-lg text-amber-200 text-xs flex items-center gap-2">
                <svg className="w-4 h-4 text-amber-500 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                </svg>
                CVE lookup: {cveError}
              </div>
            )}

            {/* Nmap Results Table */}
            {nmapFindings.length > 0 && (
              <section className="bg-zinc-900 border border-zinc-800 rounded-xl overflow-hidden shadow-2xl">
                <div className="px-6 py-4 border-b border-zinc-800 bg-zinc-900/60 flex items-center gap-3 flex-wrap">
                  <h2 className="text-lg font-bold text-white">Scan Findings</h2>
                  <span className="text-xs px-2.5 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 font-mono border border-emerald-500/20">
                    {nmapFindings.length} Open {nmapFindings.length === 1 ? 'Port' : 'Ports'}
                  </span>
                  {!cveLoading && nmapFindings.some(f => f.cves && f.cves.length > 0) && (
                    <span className="text-xs px-2.5 py-0.5 rounded-full bg-purple-500/10 text-purple-400 font-mono border border-purple-500/20">
                      {nmapFindings.reduce((a, f) => a + (f.cves?.length ?? 0), 0)} CVEs
                    </span>
                  )}
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="bg-zinc-950/40 text-slate-400 text-xs font-semibold uppercase tracking-wider border-b border-zinc-800">
                        <th className="px-5 py-3.5">Host IP</th>
                        <th className="px-5 py-3.5">Port/Proto</th>
                        <th className="px-5 py-3.5">Service</th>
                        <th className="px-5 py-3.5">Product</th>
                        <th className="px-5 py-3.5">Version</th>
                        <th className="px-5 py-3.5">Attacks</th>
                        <th className="px-5 py-3.5">CVEs {cveLoading && <Spinner small />}</th>
                        <th className="px-5 py-3.5">CPEs</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-800/80">
                      {nmapFindings.map((item, index) => (
                        <React.Fragment key={index}>
                          <tr className="hover:bg-zinc-800/20 transition-colors">
                            <td className="px-5 py-4 font-mono text-sm text-slate-300">{item.host}</td>
                            <td className="px-5 py-4">
                              <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold px-2.5 py-1 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                                {item.port}/{item.protocol}
                              </span>
                            </td>
                            <td className="px-5 py-4 font-medium text-slate-200">{item.service}</td>
                            <td className="px-5 py-4 text-slate-300">{item.product || <span className="text-slate-600 font-mono text-xs">—</span>}</td>
                            <td className="px-5 py-4 text-slate-300">{item.version || <span className="text-slate-600 font-mono text-xs">—</span>}</td>
                            <td className="px-5 py-4">
                              {PORT_ATTACKS[item.port] ? (
                                <div className="flex flex-col gap-1">
                                  {PORT_ATTACKS[item.port].map((attack, ai) => (
                                    <span key={ai} className="inline-block text-[10px] font-mono px-2 py-0.5 rounded bg-rose-500/10 text-rose-300 border border-rose-500/20 w-fit">{attack}</span>
                                  ))}
                                </div>
                              ) : <span className="text-slate-600 font-mono text-xs">—</span>}
                            </td>
                            {/* CVE column */}
                            <td className="px-5 py-4">
                              {cveLoading && !item.cves ? (
                                <span className="text-slate-600 text-xs animate-pulse">loading…</span>
                              ) : item.cves && item.cves.length > 0 ? (
                                <div className="flex flex-col gap-1">
                                  {item.cves.slice(0, 3).map(cve => (
                                    <button
                                      key={cve.id}
                                      onClick={() => setExpandedCve(expandedCve === cve.id ? null : cve.id)}
                                      className="flex items-center gap-1.5 group text-left"
                                    >
                                      <a
                                        href={cve.url} target="_blank" rel="noreferrer"
                                        onClick={e => e.stopPropagation()}
                                        className="text-[10px] font-mono text-violet-300 hover:text-violet-200 underline"
                                      >
                                        {cve.id}
                                      </a>
                                      <CvssBadge score={cve.cvssScore} severity={cve.severity} />
                                    </button>
                                  ))}
                                  {item.cves.length > 3 && (
                                    <span className="text-[10px] text-slate-500 font-mono">+{item.cves.length - 3} more</span>
                                  )}
                                </div>
                              ) : (
                                <span className="text-slate-600 font-mono text-xs">—</span>
                              )}
                            </td>
                            <td className="px-5 py-4">
                              {item.cpe.length > 0 ? (
                                <div className="flex flex-wrap gap-1">
                                  {item.cpe.map((c, i) => (
                                    <span key={i} title={c} className="text-[10px] font-mono px-2 py-0.5 bg-zinc-800 text-slate-400 rounded border border-zinc-700/60 max-w-[180px] truncate">
                                      {c.replace('cpe:/', '')}
                                    </span>
                                  ))}
                                </div>
                              ) : <span className="text-slate-600 font-mono text-xs">—</span>}
                            </td>
                          </tr>

                          {/* Expanded CVE detail */}
                          {item.cves?.map(cve => expandedCve === cve.id && (
                            <tr key={`cve-${cve.id}`}>
                              <td colSpan={8} className="bg-purple-950/10 px-5 py-3">
                                <div className="pl-4 border-l-2 border-purple-500/50 space-y-1">
                                  <div className="flex items-center gap-2">
                                    <span className="text-xs font-bold text-purple-300 font-mono">{cve.id}</span>
                                    <CvssBadge score={cve.cvssScore} severity={cve.severity} />
                                    <span className="text-xs text-slate-500 font-mono">CVSS {cve.cvssVersion} · Published {cve.published}</span>
                                    <a href={cve.url} target="_blank" rel="noreferrer" className="text-[10px] text-violet-400 hover:underline ml-auto">View on NVD →</a>
                                  </div>
                                  <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">{cve.description}</p>
                                </div>
                              </td>
                            </tr>
                          ))}

                          {/* Script outputs */}
                          {item.scriptOutputs.length > 0 && (
                            <tr>
                              <td colSpan={8} className="bg-zinc-950/20 px-5 py-3">
                                <div className="pl-4 border-l-2 border-emerald-500/50 space-y-2">
                                  <h4 className="text-xs font-semibold text-emerald-400/90 font-mono uppercase tracking-wider">Script Outputs</h4>
                                  {item.scriptOutputs.map((script, si) => (
                                    <div key={si} className="bg-zinc-950/60 rounded border border-zinc-800 p-3 font-mono text-xs text-slate-300 max-h-[150px] overflow-y-auto">
                                      <div className="text-cyan-400/80 font-bold mb-1">&gt;_ {script.id}</div>
                                      <pre className="whitespace-pre-wrap leading-relaxed text-slate-400">{script.output}</pre>
                                    </div>
                                  ))}
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </>
        )}

        {/* ══════════════ SQLI TAB ══════════════ */}
        {activeTab === 'sqli' && (
          <>
            <section className="bg-zinc-900 border border-zinc-800 rounded-xl p-6 shadow-2xl relative overflow-hidden">
              <div className="absolute top-0 left-0 w-full h-[3px] bg-gradient-to-r from-rose-600 via-orange-500 to-rose-600" />
              <div className="flex items-start gap-4 mb-6">
                <div className="w-10 h-10 rounded-lg bg-rose-500/10 border border-rose-500/20 flex items-center justify-center shrink-0">
                  <svg className="w-5 h-5 text-rose-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4" />
                  </svg>
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white mb-1">SQL Injection Scanner</h2>
                  <p className="text-sm text-slate-400">Enter a target URL to probe for SQL injection using error-based, boolean-based blind, and time-based blind techniques.</p>
                </div>
              </div>

              <div className="mb-5 p-3 bg-amber-500/5 border border-amber-500/20 rounded-lg flex items-start gap-2.5 text-xs text-amber-300/80">
                <svg className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                </svg>
                <span><strong className="text-amber-400">Authorised use only.</strong> Only scan systems you own or have explicit written permission to test.</span>
              </div>

              <form onSubmit={handleSqliScan} className="space-y-4">
                <div>
                  <label htmlFor="sqli-url" className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Target URL</label>
                  <div className="flex gap-2">
                    <div className="relative flex-1">
                      <span className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500">
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />
                        </svg>
                      </span>
                      <input
                        id="sqli-url" type="url" value={sqliUrl} onChange={e => setSqliUrl(e.target.value)}
                        placeholder="https://example.com/search?q=test" disabled={sqliLoading}
                        className="w-full bg-zinc-950 border border-zinc-700 rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-rose-500/60 focus:ring-1 focus:ring-rose-500/30 transition-all disabled:opacity-50"
                      />
                    </div>
                    <button
                      type="submit" disabled={!sqliUrl.trim() || sqliLoading}
                      className={`px-5 py-2.5 rounded-lg text-sm font-bold transition-all flex items-center gap-2 shrink-0 ${!sqliUrl.trim() || sqliLoading ? 'bg-zinc-800 text-zinc-500 cursor-not-allowed border border-zinc-700' : 'bg-rose-600 text-white hover:bg-rose-500 shadow-[0_0_15px_rgba(220,38,38,0.25)]'}`}
                    >
                      {sqliLoading ? (<><Spinner /><span>Scanning…</span></>) : (
                        <><svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" /></svg><span>Run Scan</span></>
                      )}
                    </button>
                  </div>
                  <p className="text-xs text-slate-600 mt-1.5">Include URL parameters if known (e.g. ?id=1). Common params are auto-tested if none are present.</p>
                </div>

                {sqliLoading && sqliProgress && (
                  <div className="flex items-center gap-3 p-3 bg-zinc-950/50 border border-zinc-800 rounded-lg text-sm text-slate-400">
                    <span className="relative flex h-2.5 w-2.5">
                      <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-rose-400 opacity-75" />
                      <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-rose-500" />
                    </span>
                    <span className="font-mono text-xs">{sqliProgress}</span>
                  </div>
                )}
                {sqliError && (
                  <div className="p-4 bg-rose-950/40 border border-rose-800/50 rounded-lg text-rose-200 text-sm flex items-start gap-3">
                    <svg className="w-5 h-5 text-rose-500 shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                    </svg>
                    <span>{sqliError}</span>
                  </div>
                )}
              </form>
            </section>

            {/* Technique legend */}
            <div className="flex flex-wrap gap-3 text-xs">
              {[
                { label: 'Error-Based', color: 'rose', desc: 'SQL error messages in HTTP response' },
                { label: 'Boolean-Based Blind', color: 'amber', desc: 'Response length diff on true/false conditions' },
                { label: 'Time-Based Blind', color: 'violet', desc: 'Intentional delay via sleep/waitfor payloads' },
              ].map(t => (
                <div key={t.label} className="flex items-center gap-2 px-3 py-2 bg-zinc-900 border border-zinc-800 rounded-lg">
                  <span className={`w-2 h-2 rounded-full bg-${t.color}-400`} />
                  <span className="font-semibold text-slate-300">{t.label}</span>
                  <span className="text-slate-600">—</span>
                  <span className="text-slate-500">{t.desc}</span>
                </div>
              ))}
            </div>

            {/* SQLi results */}
            {sqliResult && (
              <section className="bg-zinc-900 border border-zinc-800 rounded-xl overflow-hidden shadow-2xl">
                <div className="px-6 py-4 border-b border-zinc-800 bg-zinc-900/60">
                  <div className="flex items-center justify-between flex-wrap gap-3">
                    <div className="flex items-center gap-3">
                      <h2 className="text-lg font-bold text-white">Scan Results</h2>
                      {sqliResult.findings.length > 0 ? (
                        <span className="text-xs px-2.5 py-0.5 rounded-full bg-rose-500/10 text-rose-400 font-mono border border-rose-500/20 font-bold">
                          {sqliResult.findings.length} {sqliResult.findings.length === 1 ? 'Vulnerability' : 'Vulnerabilities'} Found
                        </span>
                      ) : (
                        <span className="text-xs px-2.5 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 font-mono border border-emerald-500/20">No Vulnerabilities Detected</span>
                      )}
                    </div>
                    <div className="flex items-center gap-4 text-xs text-slate-500 font-mono">
                      <span>Target: <span className="text-slate-300">{sqliResult.targetUrl}</span></span>
                      <span>Tests: <span className="text-slate-300">{sqliResult.totalTests}</span></span>
                    </div>
                  </div>
                </div>

                {sqliResult.findings.length === 0 ? (
                  <div className="px-6 py-16 flex flex-col items-center justify-center gap-3 text-center">
                    <div className="w-14 h-14 rounded-full bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center">
                      <svg className="w-7 h-7 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                      </svg>
                    </div>
                    <p className="text-slate-300 font-medium">No SQLi vulnerabilities detected</p>
                    <p className="text-slate-500 text-sm max-w-md">Scanned {sqliResult.totalTests} tests. This does not guarantee the target is fully secure.</p>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="bg-zinc-950/40 text-slate-400 text-xs font-semibold uppercase tracking-wider border-b border-zinc-800">
                          <th className="px-6 py-3.5">Severity</th>
                          <th className="px-6 py-3.5">Parameter</th>
                          <th className="px-6 py-3.5">Technique</th>
                          <th className="px-6 py-3.5">Payload</th>
                          <th className="px-6 py-3.5">Evidence</th>
                          <th className="px-6 py-3.5">Time</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-800/80">
                        {sqliResult.findings.map((f, i) => (
                          <tr key={i} className="hover:bg-zinc-800/20 transition-colors">
                            <td className="px-6 py-4"><SeverityBadge severity={f.severity} /></td>
                            <td className="px-6 py-4"><span className="font-mono text-sm font-semibold text-cyan-400 bg-cyan-500/10 border border-cyan-500/20 px-2 py-0.5 rounded">{f.parameter}</span></td>
                            <td className="px-6 py-4 text-sm text-slate-300 max-w-[200px]">{f.technique}</td>
                            <td className="px-6 py-4"><code className="text-xs font-mono text-rose-300 bg-rose-500/5 border border-rose-500/10 px-2 py-1 rounded break-all">{f.payload}</code></td>
                            <td className="px-6 py-4 text-xs text-slate-400 font-mono max-w-xs">
                              <div className="bg-zinc-950/50 border border-zinc-800 rounded p-2 max-h-20 overflow-y-auto">{f.evidence}</div>
                            </td>
                            <td className="px-6 py-4 text-xs font-mono text-slate-500">{f.responseTime !== undefined ? `${f.responseTime}ms` : '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}
          </>
        )}

        {/* ══════════════ HISTORY TAB ══════════════ */}
        {activeTab === 'history' && (
          <section>
            <div className="flex items-center justify-between mb-6">
              <div>
                <h2 className="text-xl font-bold text-white">Scan History</h2>
                <p className="text-sm text-slate-400 mt-1">Saved locally in your browser. Stores up to 10 recent scans.</p>
              </div>
              {history.length > 0 && (
                <button
                  onClick={handleClearAll}
                  className="px-4 py-2 rounded-lg text-xs font-semibold text-slate-400 border border-zinc-700 bg-zinc-900 hover:bg-rose-950/30 hover:border-rose-800/50 hover:text-rose-300 transition-all"
                >
                  Clear All
                </button>
              )}
            </div>

            {history.length === 0 ? (
              <div className="bg-zinc-900 border border-zinc-800 rounded-xl px-6 py-20 flex flex-col items-center justify-center gap-4 text-center">
                <div className="w-16 h-16 rounded-full bg-zinc-800 border border-zinc-700 flex items-center justify-center">
                  <svg className="w-8 h-8 text-zinc-600" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.5" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                  </svg>
                </div>
                <p className="text-slate-400 font-medium">No saved scans yet</p>
                <p className="text-slate-600 text-sm max-w-sm">Completed Nmap and SQLi scans are automatically saved here for quick access.</p>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {history.map(scan => (
                  <div
                    key={scan.id}
                    className="bg-zinc-900 border border-zinc-800 rounded-xl p-5 hover:border-zinc-700 transition-all group relative overflow-hidden"
                  >
                    {/* Top accent line */}
                    <div className={`absolute top-0 left-0 right-0 h-[2px] ${scan.type === 'nmap' ? 'bg-gradient-to-r from-emerald-500 to-cyan-500' : 'bg-gradient-to-r from-rose-600 to-orange-500'}`} />

                    <div className="flex items-start justify-between gap-2 mb-3">
                      <div className="flex items-center gap-2">
                        <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border uppercase ${scan.type === 'nmap' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-rose-500/10 text-rose-400 border-rose-500/30'}`}>
                          {scan.type === 'nmap' ? 'Nmap' : 'SQLi'}
                        </span>
                        <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${scan.findingsCount > 0 ? 'bg-amber-500/10 text-amber-400 border-amber-500/20' : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'}`}>
                          {scan.findingsCount} finding{scan.findingsCount !== 1 ? 's' : ''}
                        </span>
                      </div>
                      <button
                        onClick={() => handleDeleteScan(scan.id)}
                        className="text-zinc-600 hover:text-rose-400 transition-colors opacity-0 group-hover:opacity-100"
                        title="Delete"
                      >
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                        </svg>
                      </button>
                    </div>

                    <p className="text-sm text-slate-200 font-medium font-mono truncate mb-1" title={scan.label}>{scan.label}</p>
                    <p className="text-xs text-slate-500 mb-4">{new Date(scan.savedAt).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })}</p>

                    <button
                      onClick={() => loadScanFromHistory(scan)}
                      className={`w-full py-2 rounded-lg text-xs font-semibold transition-all border ${scan.type === 'nmap' ? 'border-emerald-500/20 text-emerald-400 hover:bg-emerald-500/10' : 'border-rose-500/20 text-rose-400 hover:bg-rose-500/10'}`}
                    >
                      Load Results →
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
      </main>

      {/* ── Footer ── */}
      <footer className="border-t border-zinc-800 py-4 text-center text-xs text-slate-600">
        VulnScribe &mdash; CS Project
      </footer>
    </div>
  );
}
