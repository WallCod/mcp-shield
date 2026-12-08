import type { SecurityFinding } from '../types.js';

const BLOCKED_SCHEMES = new Set(['file:', 'gopher:', 'dict:', 'ftp:', 'ldap:', 'tftp:']);

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  '100.100.100.200',
  '169.254.170.2',
]);

const URL_REGEX = /\b(?:https?|file|gopher|dict|ftp|ldap):\/\/[^\s"'<>]+/gi;

function isPrivateOrLoopbackHost(hostname: string): string | null {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (METADATA_HOSTS.has(host)) {
    return 'Cloud instance metadata endpoint';
  }

  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return 'Loopback or internal hostname';
  }

  // IPv4 RFC1918 & link-local checks
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 127) return 'Loopback IPv4 (127.0.0.0/8)';
    if (a === 10) return 'Private RFC1918 IPv4 (10.0.0.0/8)';
    if (a === 172 && b >= 16 && b <= 31) return 'Private RFC1918 IPv4 (172.16.0.0/12)';
    if (a === 192 && b === 168) return 'Private RFC1918 IPv4 (192.168.0.0/16)';
    if (a === 169 && b === 254) return 'Link-local IPv4 (169.254.0.0/16)';
    if (a === 0) return 'Unspecified IPv4 (0.0.0.0/8)';
  }

  // IPv6 ULA / link-local
  if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:')) {
    return 'Private or link-local IPv6 address';
  }

  return null;
}

function collectCandidateUrls(value: unknown, urls: string[] = []): string[] {
  if (typeof value === 'string') {
    const matches = value.match(URL_REGEX);
    if (matches) {
      for (const m of matches) urls.push(m);
    }
  } else if (Array.isArray(value)) {
    for (const item of value) collectCandidateUrls(item, urls);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectCandidateUrls(v, urls);
    }
  }
  return urls;
}

export function detectSsrf(args: Record<string, unknown>): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const urls = collectCandidateUrls(args);

  for (const rawUrl of urls) {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }

    if (BLOCKED_SCHEMES.has(parsed.protocol)) {
      findings.push({
        ruleId: 'SSRF-001',
        owasp: 'OWASP-ASI02',
        category: 'SSRF',
        severity: 'CRITICAL',
        score: 90,
        message: `Disallowed URL scheme "${parsed.protocol}" in tool call argument`,
        evidence: rawUrl.slice(0, 80),
      });
      continue;
    }

    if (parsed.username || parsed.password) {
      findings.push({
        ruleId: 'SSRF-002',
        owasp: 'OWASP-ASI02',
        category: 'SSRF',
        severity: 'HIGH',
        score: 65,
        message: 'URL contains embedded credentials (potential credential phishing or bypass)',
        evidence: parsed.host,
      });
    }

    const internalReason = isPrivateOrLoopbackHost(parsed.hostname);
    if (internalReason) {
      const isMetadata = METADATA_HOSTS.has(parsed.hostname.toLowerCase());
      findings.push({
        ruleId: isMetadata ? 'SSRF-METADATA' : 'SSRF-PRIVATE',
        owasp: 'OWASP-ASI02',
        category: 'SSRF',
        severity: 'CRITICAL',
        score: isMetadata ? 95 : 85,
        message: `SSRF blocked: ${internalReason} (${parsed.hostname})`,
        evidence: rawUrl.slice(0, 80),
      });
    }
  }

  return findings;
}
