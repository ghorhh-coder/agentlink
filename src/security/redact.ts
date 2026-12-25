const REDACT_PATTERNS: readonly RegExp[] = [
  /(agentlink:\/\/[^\s#]+#)[^\s"'<>]+/gi,
  /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi,
  /([?&](?:key|token|secret|credential|auth)=)[^&\s"'<>]+/gi,
  /(AGENTLINK_KEY=)[^\s"']+/gi,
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
