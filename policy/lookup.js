import { serviceState } from './readiness.js';
import { inZone } from './shape.js';

export function loadDirectory(document, plan = {}) {
  const profiles = new Map();
  for (const profile of document.profiles) {
    profiles.set(profile.id, { zones: profile.zones, records: new Map() });
  }
  for (const record of document.records) {
    profiles.get(record.profile).records.set(record.name, record);
  }
  return {
    serial: document.serial, until: document.notAfter, windowStartsAt: document.notBefore,
    from: document.notBefore, digest: plan.digest ?? null,
    readiness: Boolean(plan.readiness),
    attestations: plan.attestations ?? new Map(),
    withdrawals: plan.withdrawals ?? new Map(),
    legacy: plan.legacy ?? new Map(),
    profiles,
  };
}

function reject(reason, rcode, authoritative = false) {
  return { reason, rcode, authoritative, addresses: [], ttl: 0 };
}

function decision(reason, rcode, state) {
  return {
    reason, rcode, authoritative: true,
    addresses: [...state.addresses], ttl: state.ttl,
    basis: state.basis, until: state.until, issuer: state.issuer,
  };
}

export function decide(directory, profileId, question, now) {
  if (!directory || now >= directory.until) {
    return reject('policy-unavailable', 2);
  }
  const profile = directory.profiles.get(profileId);
  if (!profile) {
    return reject('profile-disabled', 5);
  }
  if (!profile.zones.some((zone) => inZone(question.name, zone))) {
    return reject('out-of-zone', 5);
  }
  if (question.klass !== 1) {
    return reject('unsupported-class', 5);
  }
  const record = profile.records.get(question.name);
  if (!record || record.startsAt > now || record.endsAt <= now) {
    return reject('name-unavailable', 3, true);
  }
  if (question.type !== 1) {
    return reject('type-unavailable', 0, true);
  }
  if (!directory.readiness) {
    const ttl = Math.min(record.ttl, Math.floor((record.endsAt - now) / 1000),
      Math.floor((directory.until - now) / 1000));
    return { reason: 'answer', rcode: 0, authoritative: true, addresses: [...record.addresses], ttl,
      basis: 'legacy', until: Math.min(record.endsAt, directory.until), issuer: null };
  }
  const state = serviceState(record, directory, now);
  if (state.basis === 'attestation') {
    return decision('answer-attested', 0, state);
  }
  if (state.basis === 'legacy') {
    return decision('answer-legacy', 0, state);
  }
  if (state.status === 'withdrawn') {
    return rejectAnswer('service-withdrawn', 3, state);
  }
  if (state.status === 'lapsed') {
    return rejectAnswer('service-lapsed', 3, state);
  }
  return rejectAnswer('service-pending', 3, state);
}

function rejectAnswer(reason, rcode, state) {
  return {
    reason, rcode, authoritative: true, addresses: [], ttl: 0,
    basis: 'none', until: null, issuer: state.issuer,
  };
}
