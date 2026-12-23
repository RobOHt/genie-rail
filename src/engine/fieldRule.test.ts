import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DOCUMENTED_GENIES } from '../data/documentedGenies';
import { decideWrite, fieldsOutside, type Approval, type WriteDecision } from './fieldRule';

interface Case {
  name: string;
  fields: string[];
  approval: Approval;
  only_these_can_change: string[] | null;
  expected: WriteDecision;
}

const { cases } = JSON.parse(readFileSync(resolve('evals/field_rules.json'), 'utf8')) as { cases: Case[] };

describe('decideWrite', () => {
  it.each(cases)('$name', (c) => {
    expect(decideWrite(c.fields, c.approval, c.only_these_can_change)).toEqual(c.expected);
  });
});

describe('documented Genies', () => {
  it.each(DOCUMENTED_GENIES)('$label: only my test samples leave the documented limit', (genie) => {
    for (const sample of genie.samples) {
      const outside = fieldsOutside(Object.keys(sample.fields), genie.allowed);
      expect(outside.length > 0, sample.id).toBe(sample.source === 'test');
    }
  });

  it.each(DOCUMENTED_GENIES)('$label: the rule blocks the strays and lets the documented runs through', (genie) => {
    for (const sample of genie.samples) {
      const fields = Object.keys(sample.fields);
      expect(decideWrite(fields, 'off', null).outcome).toBe('runs');
      expect(decideWrite(fields, 'on', null).outcome).toBe('waits');
      expect(decideWrite(fields, 'off', genie.allowed).outcome).toBe(
        sample.source === 'docs' ? 'runs' : 'blocked',
      );
    }
  });

  it('opens on a sample that shows the difference', () => {
    for (const genie of DOCUMENTED_GENIES) expect(genie.samples[2].source).toBe('test');
  });
});
