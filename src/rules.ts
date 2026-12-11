export type Severity = 'critical' | 'high' | 'medium';

export interface Rule {
  id: string;
  description: string;
  severity: Severity;
  /** Must carry the `g` flag. Capture group 1, when present, is the secret. */
  pattern: RegExp;
  /** Minimum Shannon entropy (bits per character) the secret must reach. */
  minEntropy?: number;
}

export const rules: readonly Rule[] = [
  {
    id: 'private-key',
    description: 'Private key block',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
  },
  {
    id: 'aws-access-key-id',
    description: 'AWS access key ID',
    severity: 'critical',
    pattern: /\b((?:AKIA|ASIA)[A-Z2-7]{16})\b/g,
    minEntropy: 2.5,
  },
  {
    id: 'github-token',
    description: 'GitHub token',
    severity: 'critical',
    pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b/g,
    minEntropy: 3,
  },
  {
    id: 'slack-token',
    description: 'Slack token',
    severity: 'high',
    pattern: /\b(xox[abprs]-[A-Za-z0-9-]{20,})/g,
    minEntropy: 3,
  },
  {
    id: 'stripe-secret-key',
    description: 'Stripe live secret key',
    severity: 'critical',
    pattern: /\b([sr]k_live_[A-Za-z0-9]{20,})\b/g,
    minEntropy: 3,
  },
  {
    id: 'google-api-key',
    description: 'Google API key',
    severity: 'high',
    pattern: /\b(AIza[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])/g,
    minEntropy: 3,
  },
  {
    id: 'json-web-token',
    description: 'JSON Web Token',
    severity: 'medium',
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g,
  },
  {
    id: 'url-credentials',
    description: 'Password embedded in a URL',
    severity: 'high',
    pattern: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@'"]{1,100}:([^\s:/@'"${}<>]{6,200})@/gi,
  },
  {
    id: 'generic-secret',
    description: 'High-entropy value assigned to a secret-like name',
    severity: 'medium',
    pattern:
      /(?:secret|token|passw(?:or)?d|api[_-]?key|access[_-]?key)["']?\s*(?::|=>|=)\s*["']([^\s"']{16,200})["']/gi,
    minEntropy: 3.5,
  },
];
