/* eslint-disable @typescript-eslint/no-explicit-any */

export type ScanType = 'nmap' | 'sqli';

export interface SavedScan {
  id: string;
  type: ScanType;
  label: string;       // filename or URL
  savedAt: string;     // ISO timestamp
  findingsCount: number;
  data: any;           // full result payload
}

const STORAGE_KEY = 'vulnscribe_scan_history';
const MAX_SAVED = 10;

function generateId(): string {
  return `scan_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
}

export function loadHistory(): SavedScan[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    return JSON.parse(raw) as SavedScan[];
  } catch {
    return [];
  }
}

export function saveScan(type: ScanType, label: string, findingsCount: number, data: any): SavedScan {
  const history = loadHistory();
  const newScan: SavedScan = {
    id: generateId(),
    type,
    label,
    savedAt: new Date().toISOString(),
    findingsCount,
    data,
  };

  // Prepend new scan, cap at MAX_SAVED (FIFO eviction of oldest)
  const updated = [newScan, ...history].slice(0, MAX_SAVED);

  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // localStorage full — remove oldest, retry
    const trimmed = [newScan, ...history].slice(0, Math.floor(MAX_SAVED / 2));
    localStorage.setItem(STORAGE_KEY, JSON.stringify(trimmed));
  }

  return newScan;
}

export function deleteScan(id: string): void {
  const history = loadHistory().filter(s => s.id !== id);
  localStorage.setItem(STORAGE_KEY, JSON.stringify(history));
}

export function clearHistory(): void {
  localStorage.removeItem(STORAGE_KEY);
}
