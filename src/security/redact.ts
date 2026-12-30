const REDACT_PATTERNS: readonly RegExp[] = [
  /(agentlink:\/\/[^\s#]+#)[^\s"'<>]+/gi,
  /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi,
  /([?&](?:api[-_]?key|access[-_]?token|client[-_]?secret|key|token|secret|credential|auth)=)[^&\s"'<>]+/gi,
  /(AGENTLINK_(?:KEY|URI)(?:\s*[:=]\s*["']?))[^\s"',}]+/gi,
  /(--key(?:\s+|=)["']?)[^\s"']+/gi,
  /(turns?:\/\/[^:\s/@]+:)[^@\s/]+/gi,
  /(credential["']?\s*[:=]\s*["']?)[^\s"',}]+/gi,
];

export function redactSecrets(input: string): string {
  let out = input;
  for (const re of REDACT_PATTERNS) {
    out = out.replace(re, "$1[REDACTED]");
  }
  return out;
}

export function errorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactSecrets(raw);
}
