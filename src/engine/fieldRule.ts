/**
 * The MCP Gateway's "Only these can change" rule, applied to one Genie write.
 * Same behaviour as python/field_rule.py. Both are tested against evals/field_rules.json.
 */
export type Approval = 'on' | 'off';
export type WriteOutcome = 'runs' | 'waits' | 'blocked';

export interface WriteDecision {
  outcome: WriteOutcome;
  outside: string[];
}

const key = (name: string) => name.trim().toLowerCase();

export function fieldsOutside(fields: string[], allowed: string[]): string[] {
  const allowedKeys = new Set(allowed.map(key));
  return fields.filter((name) => !allowedKeys.has(key(name)));
}

/** Decide before the app is called. A blocked write is never sent to a person to approve. */
export function decideWrite(
  fields: string[],
  approval: Approval,
  onlyTheseCanChange: string[] | null,
): WriteDecision {
  const outside = onlyTheseCanChange === null ? [] : fieldsOutside(fields, onlyTheseCanChange);
  if (outside.length > 0) return { outcome: 'blocked', outside };
  return { outcome: approval === 'on' ? 'waits' : 'runs', outside: [] };
}
