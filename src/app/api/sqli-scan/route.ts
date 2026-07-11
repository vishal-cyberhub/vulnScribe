/* eslint-disable @typescript-eslint/no-explicit-any */
import { NextRequest, NextResponse } from 'next/server';
import {
  SQLI_PAYLOADS,
  detectSqlError,
  SqliFinding,
  SqliScanResult,
} from '@/lib/sqliScanner';

const TIME_THRESHOLD_MS = 4000; // if response takes >4s on a time payload, flag it
const REQUEST_TIMEOUT_MS = 8000;

async function fetchWithTimeout(url: string, timeoutMs: number): Promise<{ body: string; status: number; elapsed: number }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = Date.now();
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'VulnScribe-SQLiScanner/1.0',
        Accept: 'text/html,application/xhtml+xml,*/*',
      },
      redirect: 'follow',
    });
    const body = await res.text();
    const elapsed = Date.now() - start;
    return { body, status: res.status, elapsed };
  } catch (err: any) {
    const elapsed = Date.now() - start;
    if (err.name === 'AbortError') {
      return { body: '', status: 0, elapsed };
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function buildTestUrl(baseUrl: string, paramName: string, payload: string): string {
  try {
    const url = new URL(baseUrl);
    url.searchParams.set(paramName, payload);
    return url.toString();
  } catch {
    return baseUrl;
  }
}

function extractParams(rawUrl: string): string[] {
  try {
    const url = new URL(rawUrl);
    const params: string[] = [];
    url.searchParams.forEach((_, key) => params.push(key));
    return params.length > 0 ? params : ['id', 'q', 'search', 'query', 'page', 'cat', 'user'];
  } catch {
    return ['id', 'q', 'search', 'query', 'page'];
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const targetUrl: string = body?.url?.trim();

    if (!targetUrl) {
      return NextResponse.json({ error: 'No URL provided.' }, { status: 400 });
    }

    // Validate URL
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(targetUrl);
    } catch {
      return NextResponse.json({ error: 'Invalid URL format. Include http:// or https://' }, { status: 400 });
    }

    if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
      return NextResponse.json({ error: 'Only HTTP/HTTPS URLs are allowed.' }, { status: 400 });
    }

    const params = extractParams(targetUrl);
    const findings: SqliFinding[] = [];
    let totalTests = 0;

    // Fetch baseline response for boolean-based comparison
    let baselineBody = '';
    let baselineLength = 0;
    try {
      const baseline = await fetchWithTimeout(targetUrl, REQUEST_TIMEOUT_MS);
      baselineBody = baseline.body;
      baselineLength = baselineBody.length;
    } catch {
      // Continue even if baseline fails
    }

    for (const param of params) {
      for (const payload of SQLI_PAYLOADS) {
        totalTests++;
        const testUrl = buildTestUrl(targetUrl, param, payload.value);

        try {
          const result = await fetchWithTimeout(testUrl, REQUEST_TIMEOUT_MS);

          if (payload.technique === 'error') {
            const evidence = detectSqlError(result.body);
            if (evidence) {
              findings.push({
                url: testUrl,
                parameter: param,
                method: 'GET',
                payload: payload.value,
                technique: `Error-Based (${payload.label})`,
                evidence: evidence,
                severity: 'High',
                responseTime: result.elapsed,
              });
            }
          } else if (payload.technique === 'time') {
            if (result.elapsed >= TIME_THRESHOLD_MS) {
              findings.push({
                url: testUrl,
                parameter: param,
                method: 'GET',
                payload: payload.value,
                technique: `Time-Based Blind (${payload.label})`,
                evidence: `Response delayed ${result.elapsed}ms (threshold: ${TIME_THRESHOLD_MS}ms)`,
                severity: 'High',
                responseTime: result.elapsed,
              });
            }
          } else if (payload.technique === 'boolean') {
            // Detect significant response length difference vs baseline
            const diff = Math.abs(result.body.length - baselineLength);
            const pctDiff = baselineLength > 0 ? (diff / baselineLength) * 100 : 0;
            if (pctDiff > 30 && diff > 200) {
              findings.push({
                url: testUrl,
                parameter: param,
                method: 'GET',
                payload: payload.value,
                technique: `Boolean-Based Blind (${payload.label})`,
                evidence: `Response length differs by ${diff} bytes (${pctDiff.toFixed(1)}% change from baseline)`,
                severity: 'Medium',
                responseTime: result.elapsed,
              });
            }
          }
        } catch {
          // Skip failed individual tests silently
        }
      }
    }

    // Deduplicate: keep highest-severity finding per (param, technique-type)
    const seen = new Set<string>();
    const dedupedFindings = findings.filter((f) => {
      const key = `${f.parameter}::${f.technique.split('(')[0].trim()}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    const scanResult: SqliScanResult = {
      targetUrl,
      scannedAt: new Date().toISOString(),
      totalTests,
      findings: dedupedFindings,
    };

    return NextResponse.json(scanResult, { status: 200 });
  } catch (error: any) {
    return NextResponse.json(
      { error: error?.message || 'An unexpected error occurred during the SQLi scan.' },
      { status: 500 }
    );
  }
}
