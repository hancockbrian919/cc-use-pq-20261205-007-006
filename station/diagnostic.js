import { hostname, id, inZone, integer, timestamp } from '../policy/shape.js';
import { decide, loadDirectory } from '../policy/lookup.js';
import { verifiedActive } from './lifecycle.js';

const responses = new Map([
  ['policy-unavailable', 'No effective policy for this query'],
  ['clock-regression', 'Station clock precedes a durable policy change'],
  ['profile-disabled', 'The active policy does not authorize this listener profile'],
  ['out-of-zone', 'Name is outside the authorized suffixes'],
  ['unsupported-class', 'The service only supports IN class'],
  ['name-unavailable', 'No live record is present in this profile'],
  ['type-unavailable', 'The name is live but this record type is not supported'],
  ['answer', 'The requested address set is eligible under the active policy'],
  ['answer-attested', 'Answering on a registered readiness confirmation for this address set'],
  ['answer-legacy', 'Answering only within the live boundary carried from the prior version'],
  ['service-pending', 'The candidate address set is not confirmed ready yet'],
  ['service-withdrawn', 'The readiness confirmation was retracted; the service is stopped'],
  ['service-lapsed', 'The readiness confirmation has lapsed and no live boundary remains'],
]);

const bases = new Map([
  ['attestation', 'The address set was confirmed for this profile, name and candidate'],
  ['legacy', 'Addresses remain from the prior commitment inside its own end boundary'],
  ['none', 'No current commitment; addresses are not available'],
]);

function scope(document, profile, name, at) {
  const selected = document.profiles.find(({ id: key }) => key === profile);
  const zones = selected?.zones.filter((zone) => inZone(name, zone)) ?? [];
  const record = document.records.find((candidate) => candidate.profile === profile && candidate.name === name);
  return {
    matchedZones: zones,
    record: record ? { startsAt: record.startsAt, endsAt: record.endsAt, live: record.startsAt <= at && at < record.endsAt } : null,
  };
}

export function explain(q, identity, options, at, plan = null) {
  const profile = id(options.profile, 'profile');
  const name = hostname(options.name, 'name');
  const type = integer(options.type, 1, 65535, 'type');
  timestamp(at, 'explanation time');
  return q.read(() => {
    const state = q.station();
    const active = verifiedActive(q, identity, state.active);
    const window = active && { from: active.document.notBefore, through: active.document.notAfter };
    const compiled = active && window.from <= at ? loadDirectory(active.document, plan ?? {}) : null;
    const outcome = at < state.last_change
      ? { reason: 'clock-regression', rcode: 2, addresses: [], authoritative: false, ttl: 0 }
      : decide(compiled, profile, { name, type, klass: 1 }, at);
    return {
      station: identity.name, profile, name, type, evaluatedAt: at,
      activeSerial: state.active, stagedSerial: state.staged, window,
      selection: active ? scope(active.document, profile, name, at) : null,
      reason: outcome.reason, detail: responses.get(outcome.reason),
      basis: outcome.basis ?? 'none', basisDetail: bases.get(outcome.basis ?? 'none'),
      boundary: outcome.until ?? null, issuer: outcome.issuer ?? null,
      response: { code: outcome.rcode, addresses: outcome.addresses, ttl: outcome.ttl },
    };
  });
}
