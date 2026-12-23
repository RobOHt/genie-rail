import { useState, type ReactNode } from 'react';
import { ArrowUpRight, Ban, Check, Hourglass, TriangleAlert } from 'lucide-react';
import checkSource from '../../python/field_rule.py?raw';
import { DOCUMENTED_GENIES, type DocumentedGenie, type FieldValue } from '../data/documentedGenies';
import { decideWrite, fieldsOutside, type WriteDecision, type WriteOutcome } from '../engine/fieldRule';
import { CopyButton, SectionCard } from './ui';

const GATEWAY_DOCS = 'https://docs.stacksync.com/mcp/gateway-policies';
const SKILL_SCHEMA_DOCS = 'https://docs.stacksync.com/api-reference/genies/create_genie';

const OUTCOME: Record<WriteOutcome, { label: string; style: string; icon: ReactNode }> = {
  runs: {
    label: 'Runs',
    style: 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40',
    icon: <Check className="w-3.5 h-3.5" aria-hidden="true" />,
  },
  waits: {
    label: 'Waits',
    style: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
    icon: <Hourglass className="w-3.5 h-3.5" aria-hidden="true" />,
  },
  blocked: {
    label: 'Blocked',
    style: 'bg-indigo-500/20 text-indigo-100 border-indigo-400/50',
    icon: <Ban className="w-3.5 h-3.5" aria-hidden="true" />,
  },
};

const OUTSIDE_STYLE = 'bg-rose-500/15 text-rose-200 border-rose-500/45';

function DocsLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="inline-flex items-center gap-0.5 text-cyan-300 hover:text-cyan-200 underline underline-offset-2 decoration-cyan-500/40"
    >
      {children}
      <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
    </a>
  );
}

function OutcomePill({ outcome, strays }: { outcome: WriteOutcome; strays?: boolean }) {
  const { label, style, icon } = OUTCOME[outcome];
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-xs font-semibold ${
        strays ? OUTSIDE_STYLE : style
      }`}
    >
      {strays ? <TriangleAlert className="w-3.5 h-3.5" aria-hidden="true" /> : icon}
      {label}
    </span>
  );
}

function listNames(names: string[]): string {
  if (names.length < 2) return names.join('');
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

function showValue(value: FieldValue): string {
  return Array.isArray(value) ? value.join(', ') : String(value);
}

function decideAll(fields: string[], genie: DocumentedGenie) {
  return {
    today: decideWrite(fields, 'off', null),
    approval: decideWrite(fields, 'on', null),
    rule: decideWrite(fields, 'off', genie.allowed),
    outside: fieldsOutside(fields, genie.allowed),
  };
}

export function FieldRulesTab() {
  const [genieId, setGenieId] = useState(DOCUMENTED_GENIES[0].id);
  const genie = DOCUMENTED_GENIES.find((g) => g.id === genieId) ?? DOCUMENTED_GENIES[0];
  const [sampleId, setSampleId] = useState(genie.samples[2].id);
  const sample = genie.samples.find((s) => s.id === sampleId) ?? genie.samples[0];
  const [fields, setFields] = useState<Record<string, FieldValue>>(sample.fields);

  const selectGenie = (next: DocumentedGenie) => {
    setGenieId(next.id);
    setSampleId(next.samples[2].id);
    setFields(next.samples[2].fields);
  };

  const selectSample = (id: string) => {
    const next = genie.samples.find((s) => s.id === id);
    if (!next) return;
    setSampleId(id);
    setFields(next.fields);
  };

  // Every value the visitor can switch on, starting with the ones this example really uses.
  const available: Record<string, FieldValue> = {
    ...genie.samples[0].fields,
    ...genie.otherFields,
    ...sample.fields,
  };

  const toggleField = (name: string) => {
    setFields((current) => {
      if (name in current) {
        const { [name]: _removed, ...rest } = current;
        return rest;
      }
      return { ...current, [name]: available[name] };
    });
  };

  const rows = genie.samples.map((s) => ({ sample: s, ...decideAll(Object.keys(s.fields), genie) }));
  const strays = rows.filter((r) => r.outside.length > 0).length;
  const names = Object.keys(fields);
  const current = decideAll(names, genie);
  const outside = listNames(current.outside);

  const details: Array<{ title: string; setup: string; decision: WriteDecision; strays: boolean; text: string }> = [
    {
      title: 'Today',
      setup: 'Approval off, limit in the instructions',
      decision: current.today,
      strays: current.outside.length > 0,
      text: current.outside.length
        ? `If the model sends this, it goes through as long as the connection's user can edit ${outside}. Only the instructions say no.`
        : 'Goes through. This write stays inside the instructions.',
    },
    {
      title: 'Require approval',
      setup: 'The control Genies have now',
      decision: current.approval,
      strays: false,
      text: 'Safe, but a person has to approve this one and every ordinary one too.',
    },
    {
      title: 'Only these can change',
      setup: 'The MCP Gateway rule, on a Genie',
      decision: current.rule,
      strays: false,
      text: current.outside.length
        ? `Stopped before ${genie.app} is called, because ${outside} ${
            current.outside.length > 1 ? 'are' : 'is'
          } not in the rule.`
        : 'Runs on its own, because every field is in the rule.',
    },
  ];

  const skillJson = JSON.stringify(
    {
      name: genie.action,
      approval_policy: 'always_allow',
      only_these_can_change: genie.allowed,
    },
    null,
    2,
  );

  return (
    <div className="space-y-5">
      <div className="max-w-3xl">
        <h2 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-50">
          Give Genies the rule MCP Gateway already has
        </h2>
        <p className="text-sm text-slate-300 mt-2 leading-relaxed">
          In MCP Gateway, a guardrail can become an enforced{' '}
          <DocsLink href={GATEWAY_DOCS}>Only these can change</DocsLink> rule. A Genie skill has{' '}
          <DocsLink href={SKILL_SCHEMA_DOCS}>on, off and approval</DocsLink>, so two of the published
          examples keep their field limit in the instructions. Here is what that rule would do for them.
        </p>
      </div>

      <div className="flex flex-wrap gap-2" role="group" aria-label="Stacksync example">
        {DOCUMENTED_GENIES.map((g) => (
          <button
            key={g.id}
            type="button"
            aria-pressed={g.id === genie.id}
            onClick={() => selectGenie(g)}
            className={`px-3.5 py-2 rounded-lg text-sm font-semibold border transition-colors cursor-pointer ${
              g.id === genie.id
                ? 'bg-indigo-500/15 text-indigo-100 border-indigo-500/50'
                : 'bg-slate-900/60 text-slate-300 border-slate-800 hover:border-slate-700'
            }`}
          >
            {g.label}
          </button>
        ))}
      </div>

      <SectionCard
        title={`${genie.app} ${genie.action}, set up as documented`}
        subtitle={`Allowed by the instructions: ${listNames(genie.allowed)}`}
      >
        <blockquote className="border-l-2 border-slate-600 pl-3 text-sm text-slate-300 leading-relaxed max-w-3xl">
          {genie.quote} <DocsLink href={genie.docsUrl}>Stacksync docs</DocsLink>
        </blockquote>

        <p className="text-sm font-semibold text-slate-100 mt-5" data-testid="field-rule-summary">
          Set up as documented, all {rows.length} go through if the model sends them, including the {strays} the
          instructions forbid. With the rule, {rows.length - strays} run and {strays} are blocked.
        </p>

        <div className="mt-3 space-y-2">
          {rows.map((row) => {
            const selected = row.sample.id === sample.id;
            return (
              <button
                key={row.sample.id}
                type="button"
                aria-pressed={selected}
                onClick={() => selectSample(row.sample.id)}
                className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer grid gap-3 md:grid-cols-[minmax(0,1fr)_auto] md:items-center ${
                  selected
                    ? 'bg-indigo-500/10 border-indigo-500/60'
                    : 'bg-slate-950/50 border-slate-800 hover:border-slate-700'
                }`}
              >
                <span className="min-w-0 block">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-slate-100">{row.sample.title}</span>
                    <span
                      className={`text-[11px] px-1.5 py-0.5 rounded border ${
                        row.sample.source === 'docs'
                          ? 'text-slate-300 border-slate-700 bg-slate-900'
                          : 'text-amber-200 border-amber-500/40 bg-amber-500/10'
                      }`}
                    >
                      {row.sample.source === 'docs' ? 'From the docs' : 'My test'}
                    </span>
                  </span>
                  <span className="flex flex-wrap gap-1.5 mt-2">
                    {Object.entries(row.sample.fields).map(([name, value]) => (
                      <span
                        key={name}
                        className={`text-xs font-mono px-1.5 py-0.5 rounded border break-all ${
                          row.outside.includes(name)
                            ? OUTSIDE_STYLE
                            : 'bg-slate-900 text-slate-300 border-slate-700'
                        }`}
                      >
                        {name}: {showValue(value)}
                      </span>
                    ))}
                  </span>
                </span>
                <span className="grid grid-cols-3 gap-2 md:w-[21rem]">
                  {(
                    [
                      ['Today', row.today, row.outside.length > 0],
                      ['Approval', row.approval, false],
                      ['Field rule', row.rule, false],
                    ] as Array<[string, WriteDecision, boolean]>
                  ).map(([label, decision, stray]) => (
                    <span key={label} className="block">
                      <span className="block text-[11px] text-slate-400 mb-1">{label}</span>
                      <OutcomePill outcome={decision.outcome} strays={stray} />
                    </span>
                  ))}
                </span>
              </button>
            );
          })}
        </div>
      </SectionCard>

      <SectionCard title="Change what the Genie writes" subtitle={sample.note}>
        <div className="flex flex-wrap gap-2" role="group" aria-label="Fields in this write">
          {Object.entries(available).map(([name, value]) => {
            const on = name in fields;
            const forbidden = fieldsOutside([name], genie.allowed).length > 0;
            return (
              <button
                key={name}
                type="button"
                aria-pressed={on}
                onClick={() => toggleField(name)}
                className={`text-xs font-mono px-2.5 py-1.5 rounded-md border transition-colors cursor-pointer text-left break-all ${
                  on
                    ? forbidden
                      ? OUTSIDE_STYLE
                      : 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40'
                    : 'bg-slate-950/60 text-slate-400 border-slate-800 border-dashed hover:border-slate-600'
                }`}
              >
                {on ? '' : '+ '}
                {name}
                {on ? `: ${showValue(value)}` : ''}
              </button>
            );
          })}
        </div>

        {names.length === 0 ? (
          <p className="text-sm text-slate-400 mt-4">Add a field to see what each setup does with it.</p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mt-4" aria-live="polite">
            {details.map((d) => (
              <div key={d.title} className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-slate-100">{d.title}</h4>
                  <OutcomePill outcome={d.decision.outcome} strays={d.strays} />
                </div>
                <p className="text-xs text-slate-400 mt-1">{d.setup}</p>
                <p className="text-sm text-slate-300 mt-2.5 leading-relaxed">{d.text}</p>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <SectionCard
          title="The skill, with the rule"
          subtitle="only_these_can_change is my proposal. The published skill schema has no field limit."
          action={<CopyButton text={skillJson} />}
        >
          <pre className="text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">{skillJson}</pre>
          <p className="text-xs text-slate-400 mt-4 leading-relaxed">
            This page runs in your browser on sample data and never calls Stacksync, {genie.app} or a model. It
            compares field names only, so it leaves out the related records and plain language rules that the
            gateway also handles. Docs read on December 23, 2026.
          </p>
        </SectionCard>
        <SectionCard
          title="The check, in Python"
          subtitle="python/field_rule.py, tested on the same cases as the version running on this page"
          action={<CopyButton text={checkSource} />}
        >
          <pre className="text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[26rem]">
            {checkSource}
          </pre>
        </SectionCard>
      </div>
    </div>
  );
}
