import { commitments, serviceReport } from './readiness.js';
import { inZone } from './shape.js';

function mapRecords(profiles, records) {
  return new Map(records.filter((record) => profiles.has(record.profile))
    .map((record) => [record.profile + '/' + record.name, record]));
}

function scopes(document) {
  return new Map(document?.profiles.map((profile) => [profile.id, profile.zones]) ?? []);
}

function changeScope(id, prior, next) {
  if (!prior) {
    return { profile: id, change: 'added', added: next, removed: [] };
  }
  if (!next) {
    return { profile: id, change: 'removed', added: [], removed: prior };
  }
  const removed = prior.filter((old) => !next.some((zone) => inZone(old, zone)));
  const added = next.filter((zone) => !prior.some((old) => inZone(zone, old)));
  return removed.length || added.length ? { profile: id, change: 'modified', added, removed } : null;
}

function reachable(plan, record, policy, at) {
  if (!record || !policy) {
    return { addresses: [], ttl: null, until: null };
  }
  const effective = { ...(plan ?? {}), serial: policy.serial, from: policy.notBefore, until: policy.notAfter };
  const matches = commitments(policy, effective, at).filter((entry) =>
    entry.profile === record.profile && entry.name === record.name);
  return matches.length ? { addresses: matches[0].addresses, ttl: matches[0].ttl, until: matches[0].until }
    : { addresses: [], ttl: null, until: null };
}

function changeRecord(key, before, after, plans, at) {
  const old = before.get(key);
  const next = after.get(key);
  const prior = reachable(plans.before, old, plans.beforeDocument, at);
  const later = reachable(plans.after, next, plans.afterDocument, at);
  const different = JSON.stringify(old) !== JSON.stringify(next)
    || Boolean(old) !== Boolean(next)
    || (prior.addresses.length > 0) !== (later.addresses.length > 0);
  if (!different) {
    return null;
  }
  return {
    name: (next ?? old).name, profile: (next ?? old).profile,
    change: !old ? 'added' : !next ? 'removed' : 'modified',
    reachable: {
      before: prior.addresses, after: later.addresses,
    },
    ttl: { before: prior.ttl, after: later.ttl },
    cutoverRisk: prior.addresses.length > 0 && (
      later.addresses.length === 0 || old.addresses.some((address) => !next.addresses.includes(address))
    ),
  };
}

export function preview({ at, before, after, beforePlan = null, afterPlan = null }) {
  const priorScope = scopes(before);
  const nextScope = scopes(after);
  const plans = {
    before: beforePlan, after: afterPlan,
    beforeDocument: before, afterDocument: after,
  };
  const scopeChanges = [...new Set([...priorScope.keys(), ...nextScope.keys()])].sort()
    .map((id) => changeScope(id, priorScope.get(id), nextScope.get(id))).filter(Boolean);
  const prior = mapRecords(priorScope, before?.records ?? []);
  const next = mapRecords(nextScope, after.records);
  const recordChanges = [...new Set([...prior.keys(), ...next.keys()])].sort()
    .map((key) => changeRecord(key, prior, next, plans, at)).filter(Boolean);
  const impact = {
    scopeChanges: scopeChanges.length,
    recordChanges: recordChanges.length,
    interruptedRecords: recordChanges.filter((record) => record.cutoverRisk).length,
  };
  const readiness = {
    before: beforePlan?.readiness ? serviceReport(before, beforePlan, at) : null,
    candidate: afterPlan?.readiness ? serviceReport(after, afterPlan, at, { candidate: true }) : null,
  };
  return {
    at, active: before?.serial ?? null, candidate: after.serial,
    candidateReady: after.notBefore <= at && at < after.notAfter,
    impact, scopeChanges, recordChanges, readiness,
  };
}
