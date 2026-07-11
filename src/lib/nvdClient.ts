/* eslint-disable @typescript-eslint/no-explicit-any */

export interface CveEntry {
  id: string;
  description: string;
  cvssScore: number | null;
  cvssVersion: string;
  severity: string;
  published: string;
  url: string;
}

/**
 * Fetches CVEs from NVD API v2 by CPE name.
 * Rate limit: 5 req/30s without API key, 50 req/30s with key.
 */
export async function fetchCvesByCpe(cpeName: string, apiKey?: string): Promise<CveEntry[]> {
  const encoded = encodeURIComponent(cpeName);
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encoded}&resultsPerPage=10`;

  const headers: Record<string, string> = {
    'Accept': 'application/json',
  };
  if (apiKey) headers['apiKey'] = apiKey;

  const res = await fetch(url, { headers, next: { revalidate: 3600 } }); // cache 1h
  if (!res.ok) {
    throw new Error(`NVD API returned ${res.status}: ${res.statusText}`);
  }

  const data = await res.json();
  const vulnerabilities: any[] = data?.vulnerabilities ?? [];

  return vulnerabilities.map((v: any) => {
    const cve = v.cve;
    const id: string = cve?.id ?? 'Unknown';
    const published: string = cve?.published ?? '';

    // Description (prefer English)
    const descriptions: any[] = cve?.descriptions ?? [];
    const engDesc = descriptions.find((d: any) => d.lang === 'en');
    const description: string = engDesc?.value ?? 'No description available.';

    // CVSS score — try v3.1, then v3.0, then v2
    let cvssScore: number | null = null;
    let cvssVersion = 'N/A';
    let severity = 'Unknown';
    const metrics = cve?.metrics ?? {};

    if (metrics.cvssMetricV31?.[0]) {
      const m = metrics.cvssMetricV31[0].cvssData;
      cvssScore = m?.baseScore ?? null;
      cvssVersion = '3.1';
      severity = m?.baseSeverity ?? metrics.cvssMetricV31[0].baseSeverity ?? 'Unknown';
    } else if (metrics.cvssMetricV30?.[0]) {
      const m = metrics.cvssMetricV30[0].cvssData;
      cvssScore = m?.baseScore ?? null;
      cvssVersion = '3.0';
      severity = m?.baseSeverity ?? metrics.cvssMetricV30[0].baseSeverity ?? 'Unknown';
    } else if (metrics.cvssMetricV2?.[0]) {
      const m = metrics.cvssMetricV2[0].cvssData;
      cvssScore = m?.baseScore ?? null;
      cvssVersion = '2.0';
      severity = metrics.cvssMetricV2[0].baseSeverity ?? 'Unknown';
    }

    return {
      id,
      description,
      cvssScore,
      cvssVersion,
      severity: severity.charAt(0).toUpperCase() + severity.slice(1).toLowerCase(),
      published: published ? new Date(published).toLocaleDateString('en-IN') : 'Unknown',
      url: `https://nvd.nist.gov/vuln/detail/${id}`,
    };
  });
}

/** Sleep helper for rate-limit backoff */
export function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}
