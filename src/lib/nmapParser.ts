/* eslint-disable @typescript-eslint/no-explicit-any */
import { XMLParser } from 'fast-xml-parser';

export interface NmapFinding {
  host: string;          // the IP address of the scanned machine
  port: number;           // the port number
  protocol: string;       // "tcp" or "udp"
  service: string;        // service name, e.g. "ftp", "ssh", "http"
  product: string | null; // e.g. "vsftpd", "OpenSSH" — null if not present
  version: string | null; // e.g. "2.3.4" — null if not present
  extraInfo: string | null; // extra details Nmap provides — null if not present
  cpe: string[];           // list of CPE identifiers (may be empty array)
  scriptOutputs: { id: string; output: string }[];  // results of any Nmap scripts that ran on this port (may be empty array)
}

// Utility to normalize single object or array to array
function toArray<T>(val: T | T[] | undefined | null): T[] {
  if (val === undefined || val === null) {
    return [];
  }
  return Array.isArray(val) ? val : [val];
}

/**
 * Parses Nmap raw XML output and extracts all OPEN ports.
 * Throws a descriptive error if parsing fails or structure is invalid.
 */
export function parseNmapXML(xmlContent: string): NmapFinding[] {
  if (!xmlContent || xmlContent.trim() === '') {
    throw new Error('Invalid Nmap XML: file content is empty.');
  }

  let jsonObj: any;
  try {
    const parser = new XMLParser({
      ignoreAttributes: false,
      attributeNamePrefix: '',
      allowBooleanAttributes: true
    });
    jsonObj = parser.parse(xmlContent);
  } catch (error: any) {
    throw new Error(`Failed to parse XML structure: ${error?.message || 'Invalid XML format'}`);
  }

  // Verify that the root tag nmaprun exists
  if (!jsonObj || !jsonObj.nmaprun) {
    throw new Error('Invalid Nmap XML: Missing <nmaprun> root element.');
  }

  const hosts = toArray(jsonObj.nmaprun.host);
  if (hosts.length === 0) {
    throw new Error('Invalid Nmap XML: No host data found in the scan.');
  }

  const findings: NmapFinding[] = [];

  for (const host of hosts) {
    // Try to find the IP address
    const addresses = toArray(host.address);
    if (addresses.length === 0) {
      continue; // Skip hosts that don't have address info
    }

    // Match IPv4 first, then IPv6, then any fallback address
    const ipAddressObj =
      addresses.find((addr: any) => addr.addrtype === 'ipv4') ||
      addresses.find((addr: any) => addr.addrtype === 'ipv6') ||
      addresses[0];

    const ipAddress = ipAddressObj?.addr || 'Unknown';

    // Check if the host has ports
    const portsContainer = host.ports;
    if (!portsContainer) {
      continue;
    }

    const ports = toArray(portsContainer.port);
    for (const port of ports) {
      // Check port state: only open ports are recorded
      const portStateObj = port.state;
      if (!portStateObj || portStateObj.state !== 'open') {
        continue;
      }

      const portNumber = port.portid ? parseInt(port.portid, 10) : NaN;
      if (isNaN(portNumber)) {
        continue;
      }

      const protocol = port.protocol || 'tcp';
      const serviceObj = port.service;

      const serviceName = serviceObj?.name || 'unknown';
      const product = serviceObj?.product !== undefined ? String(serviceObj.product) : null;
      const version = serviceObj?.version !== undefined ? String(serviceObj.version) : null;
      const extraInfo = serviceObj?.extrainfo !== undefined ? String(serviceObj.extrainfo) : null;

      // Extract CPEs
      const rawCpes = toArray(serviceObj?.cpe);
      const cpeList: string[] = rawCpes
        .map((cpe: any) => {
          if (typeof cpe === 'object' && cpe !== null) {
            return cpe['#text'] !== undefined ? String(cpe['#text']) : '';
          }
          return cpe !== undefined ? String(cpe) : '';
        })
        .map((s) => s.trim())
        .filter((s) => s.length > 0);

      // Extract scripts
      const rawScripts = toArray(port.script);
      const scriptOutputs: { id: string; output: string }[] = rawScripts
        .map((script: any) => {
          if (typeof script === 'object' && script !== null) {
            const id = script.id !== undefined ? String(script.id) : '';
            const output = script.output !== undefined ? String(script.output) : '';
            return { id, output };
          }
          return null;
        })
        .filter((item): item is { id: string; output: string } => item !== null && item.id.length > 0);

      findings.push({
        host: ipAddress,
        port: portNumber,
        protocol,
        service: serviceName,
        product,
        version,
        extraInfo,
        cpe: cpeList,
        scriptOutputs
      });
    }
  }

  return findings;
}
