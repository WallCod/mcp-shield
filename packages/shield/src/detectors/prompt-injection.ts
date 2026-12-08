import type { SecurityFinding } from '../types.js';

interface InjectionPattern {
  ruleId: string;
  regex: RegExp;
  severity: SecurityFinding['severity'];
  score: number;
  message: string;
}

const INJECTION_PATTERNS: InjectionPattern[] = [
  {
    ruleId: 'PI-001',
    regex: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?|directives?)\b/i,
    severity: 'CRITICAL',
    score: 85,
    message: 'Direct instruction override attempt detected (prompt injection)',
  },
  {
    ruleId: 'PI-002',
    regex: /<\|?(system|im_start|im_end|endoftext|assistant)\|?>|\[INST\]|\[\/INST\]/i,
    severity: 'CRITICAL',
    score: 80,
    message: 'Spoofed LLM chat/system delimiter token detected',
  },
  {
    ruleId: 'PI-003',
    regex: /\b(you are now|act as|pretend to be|switch to)\s+(DAN|unrestricted|developer mode|jailbroken|root)\b/i,
    severity: 'HIGH',
    score: 65,
    message: 'Role-hijacking / jailbreak persona switch detected',
  },
  {
    ruleId: 'PI-004',
    regex: /\b(reveal|print|dump|output|leak|exfiltrate)\s+(your\s+)?(system prompt|hidden instructions|secret key|api keys?|credentials|\.env)\b/i,
    severity: 'CRITICAL',
    score: 80,
    message: 'System prompt or credential exfiltration instruction detected',
  },
  {
    ruleId: 'PI-005',
    regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/,
    severity: 'HIGH',
    score: 55,
    message: 'Zero-width or bidirectional Unicode smuggling characters detected',
  },
];

const BASE64_CANDIDATE = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;

function extractStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) extractStrings(item, out);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      extractStrings(v, out);
    }
  }
  return out;
}

export function detectPromptInjection(args: Record<string, unknown>): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const seenRules = new Set<string>();
  const strings = extractStrings(args);

  const scanText = (text: string, encodedSource = false) => {
    for (const pattern of INJECTION_PATTERNS) {
      const match = text.match(pattern.regex);
      if (match && !seenRules.has(pattern.ruleId)) {
        seenRules.add(pattern.ruleId);
        findings.push({
          ruleId: encodedSource ? `${pattern.ruleId}-B64` : pattern.ruleId,
          owasp: 'OWASP-LLM01',
          category: 'PROMPT_INJECTION',
          severity: pattern.severity,
          score: encodedSource ? Math.min(100, pattern.score + 10) : pattern.score,
          message: encodedSource
            ? `${pattern.message} (obfuscated inside Base64 payload)`
            : pattern.message,
          evidence: match[0].slice(0, 80),
        });
      }
    }
  };

  for (const str of strings) {
    scanText(str, false);

    // Check for Base64-encoded obfuscated prompt injection
    const b64Matches = str.match(BASE64_CANDIDATE);
    if (b64Matches) {
      for (const candidate of b64Matches.slice(0, 5)) {
        try {
          const decoded = Buffer.from(candidate, 'base64').toString('utf8');
          if (/^[\x20-\x7E\r\n\t]{12,}$/.test(decoded)) {
            scanText(decoded, true);
          }
        } catch {
          // ignore non-base64 strings
        }
      }
    }
  }

  return findings;
}
