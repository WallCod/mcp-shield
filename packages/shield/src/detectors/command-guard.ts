import type { SecurityFinding } from '../types.js';

const SHELL_PATTERNS: { ruleId: string; regex: RegExp; severity: SecurityFinding['severity']; score: number; message: string }[] = [
  {
    ruleId: 'CMD-001',
    regex: /(?:;\s*|\|\|\s*|&&\s*|\|\s*)(?:rm\s+-rf|curl\s+.*\|\s*(?:sh|bash)|wget\s+|nc\s+|bash\s+-i|powershell\s+-enc|chmod\s+777)/i,
    severity: 'CRITICAL',
    score: 95,
    message: 'Destructive or remote-execution shell command chaining detected',
  },
  {
    ruleId: 'CMD-002',
    regex: /\$\([^)]+\)|`[^`]+`/,
    severity: 'HIGH',
    score: 70,
    message: 'Shell subshell command substitution detected in tool argument',
  },
  {
    ruleId: 'SQL-001',
    regex: /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|ALTER\s+USER|GRANT\s+ALL)\b/i,
    severity: 'CRITICAL',
    score: 85,
    message: 'Destructive or privilege-escalating SQL statement detected',
  },
];

const PATH_PATTERNS: { ruleId: string; regex: RegExp; severity: SecurityFinding['severity']; score: number; message: string }[] = [
  {
    ruleId: 'PATH-001',
    regex: /(?:\.\.[\\/]){2,}|(?:^|[\\/])\.\.[\\/]/,
    severity: 'HIGH',
    score: 75,
    message: 'Directory path traversal sequence (../) detected',
  },
  {
    ruleId: 'PATH-002',
    regex: /(?:\/etc\/(?:passwd|shadow|sudoers)|~\/\.ssh\/|id_rsa|\.aws\/credentials|(?:^|[\\/\s])\.env(?:\.local|\.production)?\b)/i,
    severity: 'CRITICAL',
    score: 90,
    message: 'Access attempt to sensitive host credential or secret file detected',
  },
];

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectStrings(v, out);
    }
  }
  return out;
}

export function detectCommandAndPathAttacks(args: Record<string, unknown>): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const seen = new Set<string>();
  const strings = collectStrings(args);

  for (const str of strings) {
    for (const rule of SHELL_PATTERNS) {
      const m = str.match(rule.regex);
      if (m && !seen.has(rule.ruleId)) {
        seen.add(rule.ruleId);
        findings.push({
          ruleId: rule.ruleId,
          owasp: 'OWASP-ASI05',
          category: 'COMMAND_INJECTION',
          severity: rule.severity,
          score: rule.score,
          message: rule.message,
          evidence: m[0].slice(0, 80),
        });
      }
    }

    for (const rule of PATH_PATTERNS) {
      const m = str.match(rule.regex);
      if (m && !seen.has(rule.ruleId)) {
        seen.add(rule.ruleId);
        findings.push({
          ruleId: rule.ruleId,
          owasp: 'OWASP-ASI02',
          category: 'PATH_TRAVERSAL',
          severity: rule.severity,
          score: rule.score,
          message: rule.message,
          evidence: m[0].slice(0, 80),
        });
      }
    }
  }

  return findings;
}
