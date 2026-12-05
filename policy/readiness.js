import { createHash, sign, verify } from 'node:crypto';
import {
  check, fields, fixedBase64, hostname, id, integer, items, ipv4, MAX_SERIAL,
  sortedUnique, timestamp,
} from './shape.js';

const ATTESTATION_DOMAIN = 'exhibit-station.readiness.v1';
const WITHDRAWAL_DOMAIN = 'exhibit-station.readiness-withdrawal.v1';
const DIGEST = /^[0-9a-f]{64}$/;
const STOP_REASONS = ['service-stopped', 'address-changed', 'event-ended'];

export function hash(data) {
  return createHash('sha256').update(data).digest('hex');
}

function digest(value, place) {
  check(typeof value === 'string' && DIGEST.test(value), 'invalid_digest', `${place} must be a lowercase hex digest`);
  return value;
}

function signedBytes(domain, document) {
  return Buffer.from(JSON.stringify([domain, document]));
}

function keyType(key, type) {
  check(key?.asymmetricKeyType === 'ed25519' && key?.type === type,
    'invalid_key', `Readiness key must be an Ed25519 ${type} key`);
}

export function normalAttestation(raw) {
  fields(raw, ['version', 'kind', 'station', 'profile', 'name', 'serial', 'policyDigest',
    'addresses', 'readyAt', 'expiresAt', 'issuedAt', 'issuer'], 'readiness attestation');
  check(raw.version === 1 && raw.kind === 'readiness', 'invalid_version',
    'Expected readiness attestation format 1');
  const readyAt = timestamp(raw.readyAt, 'readyAt');
  const expiresAt = timestamp(raw.expiresAt, 'expiresAt');
  check(expiresAt > readyAt, 'invalid_window', 'Readiness window must be positive');
  const issuedAt = timestamp(raw.issuedAt, 'issuedAt');
  check(issuedAt <= expiresAt, 'invalid_window', 'issuance follows readiness expiry');
  return {
    version: 1, kind: 'readiness',
    station: id(raw.station, 'station'),
    profile: id(raw.profile, 'profile'),
    name: hostname(raw.name, 'name'),
    serial: integer(raw.serial, 1, MAX_SERIAL, 'serial'),
    policyDigest: digest(raw.policyDigest, 'policyDigest'),
    addresses: sortedUnique(items(raw.addresses, 24, 'addresses').map(ipv4),
      (address) => address, 'addresses'),
    readyAt, expiresAt, issuedAt,
    issuer: id(raw.issuer, 'issuer'),
  };
}

export function attestationDigest(document) {
  return hash(signedBytes(ATTESTATION_DOMAIN, document));
}

export function signAttestation(raw, key) {
  keyType(key, 'private');
  const document = normalAttestation(raw);
  check(document.addresses.length > 0, 'empty_addresses', 'A readiness attestation needs addresses');
  return {
    document,
    signature: sign(null, signedBytes(ATTESTATION_DOMAIN, document), key).toString('base64'),
  };
}

export function verifyAttestation(raw, key, station) {
  keyType(key, 'public');
  fields(raw, ['document', 'signature'], 'signed readiness attestation');
  const document = normalAttestation(raw.document);
  check(document.addresses.length > 0, 'empty_addresses', 'A readiness attestation needs addresses');
  check(document.station === station, 'wrong_station', 'Readiness attestation belongs to another station');
  const signature = fixedBase64(raw.signature, 64, 'signature');
  const bytes = signedBytes(ATTESTATION_DOMAIN, document);
  check(verify(null, bytes, key, signature), 'bad_signature', 'Readiness signature failed verification');
  return { document, signature: raw.signature, digest: hash(bytes) };
}

export function normalWithdrawal(raw) {
  fields(raw, ['version', 'kind', 'station', 'profile', 'name', 'serial', 'policyDigest',
    'attestation', 'issuer', 'reason', 'at'], 'readiness withdrawal');
  check(raw.version === 1 && raw.kind === 'readiness-withdrawal', 'invalid_version',
    'Expected readiness withdrawal format 1');
  check(STOP_REASONS.includes(raw.reason), 'invalid_reason', 'Choose a supported stop reason');
  return {
    version: 1, kind: 'readiness-withdrawal',
    station: id(raw.station, 'station'),
    profile: id(raw.profile, 'profile'),
    name: hostname(raw.name, 'name'),
    serial: integer(raw.serial, 1, MAX_SERIAL, 'serial'),
    policyDigest: digest(raw.policyDigest, 'policyDigest'),
    attestation: digest(raw.attestation, 'attestation'),
    issuer: id(raw.issuer, 'issuer'),
    reason: raw.reason,
    at: timestamp(raw.at, 'at'),
  };
}

export function signWithdrawal(raw, key) {
  keyType(key, 'private');
  const document = normalWithdrawal(raw);
  return {
    document,
    signature: sign(null, signedBytes(WITHDRAWAL_DOMAIN, document), key).toString('base64'),
  };
}

export function verifyWithdrawal(raw, key, station) {
  keyType(key, 'public');
  fields(raw, ['document', 'signature'], 'signed readiness withdrawal');
  const document = normalWithdrawal(raw.document);
  check(document.station === station, 'wrong_station', 'Readiness withdrawal belongs to another station');
  const signature = fixedBase64(raw.signature, 64, 'signature');
  const bytes = signedBytes(WITHDRAWAL_DOMAIN, document);
  check(verify(null, bytes, key, signature), 'bad_signature', 'Withdrawal signature failed verification');
  return { document, signature: raw.signature, digest: hash(bytes) };
}

export function serviceKey(profile, name, serial, policyDigest) {
  return [profile, name, serial, policyDigest].join('/');
}

export function attestationMap(rows) {
  const map = new Map();
  for (const row of rows) {
    const entry = {
      digest: row.digest, issuer: row.issuer, addresses: JSON.parse(row.addresses),
      readyAt: row.ready_at, expiresAt: row.expires_at, registeredAt: row.registered_at,
    };
    const key = serviceKey(row.profile, row.name, row.serial, row.policy_digest);
    if (!map.has(key)) {
      map.set(key, []);
    }
    map.get(key).push(entry);
  }
  return map;
}

export function withdrawalMap(rows) {
  const map = new Map();
  for (const row of rows) {
    const entry = { attestation: row.attestation, issuer: row.issuer,
      reason: row.reason, at: row.registered_at };
    const key = serviceKey(row.profile, row.name, row.serial, row.policy_digest);
    if (!map.has(key)) {
      map.set(key, []);
    }
    map.get(key).push(entry);
  }
  return map;
}



function withdrawnBefore(entry, withdrawals, at) {
  return withdrawals.some((item) => item.attestation === entry.digest && item.at <= at
    && item.issuer === entry.issuer);
}

function inRecordWindow(record, plan, at) {
  return at >= (plan.from ?? 0) && at < plan.until && at >= record.startsAt && at < record.endsAt;
}

function windowEnd(record, plan, at) {
  return Math.min(record.endsAt, plan.until);
}

function secondsBetween(end, at) {
  return Math.max(0, Math.floor((end - at) / 1000));
}

function stateResult(status, extra) {
  return {
    status, basis: 'none', addresses: [], ttl: 0, until: null,
    issuer: null, readyAt: null, expiresAt: null, withdrawal: null, ...extra,
  };
}

// Evaluate one candidate record against registered readiness facts. The legacy
// commitment (if any) may only be used while it is still an honourable old
// promise, never after a confirmation was withdrawn or has lapsed.
export function serviceState(record, plan, at) {
  const key = serviceKey(record.profile, record.name, plan.serial, plan.digest);
  const attestations = plan.attestations.get(key) ?? [];
  const withdrawals = plan.withdrawals.get(key) ?? [];
  const legacy = plan.legacy.get(record.profile + '/' + record.name) ?? null;
  const used = attestations
    .filter((entry) => !withdrawnBefore(entry, withdrawals, at))
    .sort((left, right) => (left.readyAt < right.readyAt ? -1 : left.readyAt > right.readyAt ? 1
      : left.registeredAt - right.registeredAt));
  const enabled = used.find((entry) => inRecordWindow(record, plan, at)
    && at >= entry.registeredAt && at >= entry.readyAt && at < entry.expiresAt);
  if (enabled) {
    const until = Math.min(enabled.expiresAt, windowEnd(record, plan, at));
    return stateResult('enabled', {
      basis: 'attestation', addresses: [...enabled.addresses],
      ttl: Math.min(record.ttl, secondsBetween(until, at)), until,
      issuer: enabled.issuer, readyAt: enabled.readyAt, expiresAt: enabled.expiresAt,
    });
  }
  if (at >= record.endsAt) {
    return stateResult('ended', { until: record.endsAt });
  }
  const withdrawn = withdrawals.find((entry) => entry.at <= at);
  if (withdrawn) {
    return stateResult('withdrawn', {
      withdrawal: { at: withdrawn.at, reason: withdrawn.reason, issuer: withdrawn.issuer },
      issuer: withdrawn.issuer,
    });
  }
  if (attestations.length && attestations.every((entry) => at >= entry.expiresAt)) {
    return stateResult('lapsed', {
      expiresAt: Math.max(...attestations.map((entry) => entry.expiresAt)),
      issuer: attestations[0].issuer,
    });
  }
  const carry = legacy && at < legacy.until && at < record.endsAt && at < plan.until;
  if (carry) {
    const until = Math.min(legacy.until, record.endsAt, plan.until);
    const pending = used.find((entry) => at < entry.readyAt);
    return stateResult('carrying', {
      basis: 'legacy', addresses: [...legacy.addresses],
      ttl: Math.min(legacy.ttl, secondsBetween(until, at)), until,
      issuer: pending?.issuer ?? null, readyAt: pending?.readyAt ?? null,
      expiresAt: pending?.expiresAt ?? null,
    });
  }
  const waiting = used.find((entry) => at < entry.readyAt && at < entry.expiresAt);
  if (waiting) {
    return stateResult('pending', {
      issuer: waiting.issuer, readyAt: waiting.readyAt, expiresAt: waiting.expiresAt,
    });
  }
  return stateResult('pending');
}



export function commitments(document, plan, at) {
  const window = { from: plan.from ?? document.notBefore, serial: document.serial,
    until: plan.until ?? document.notAfter };
  const scoped = plan.from === undefined ? { ...plan, ...window } : plan;
  const result = [];
  for (const record of document.records) {
    if (!plan.readiness) {
      if (at >= window.from && at >= record.startsAt && at < record.endsAt && at < window.until) {
        result.push({
          profile: record.profile, name: record.name, addresses: [...record.addresses],
          ttl: record.ttl, until: Math.min(record.endsAt, window.until),
        });
      }
      continue;
    }
    const state = serviceState(record, scoped, at);
    if (state.basis !== 'none' && state.addresses.length) {
      result.push({
        profile: record.profile, name: record.name, addresses: [...state.addresses],
        ttl: state.ttl, until: state.until,
      });
    }
  }
  return result;
}

function serviceLine(record, plan, at) {
  const state = serviceState(record, plan, at);
  return {
    profile: record.profile, name: record.name, status: state.status, basis: state.basis,
    addresses: state.addresses, ttl: state.ttl, until: state.until, issuer: state.issuer,
    readyAt: state.readyAt, expiresAt: state.expiresAt, withdrawal: state.withdrawal,
  };
}

export function serviceReport(document, plan, at, { candidate = false } = {}) {
  const services = document.records.map((record) => serviceLine(record, plan, at));
  const present = new Set(services.map((entry) => entry.profile + '/' + entry.name));
  const retired = [];
  for (const [key, legacy] of plan.legacy) {
    if (!present.has(key)) {
      retired.push({ profile: legacy.profile, name: legacy.name, status: 'retired',
        addresses: [], previousUntil: legacy.until, reason: 'service-retired' });
    }
  }
  const pendingOwners = services
    .filter((entry) => entry.status === 'pending' || entry.status === 'carrying')
    .map((entry) => ({ profile: entry.profile, name: entry.name, status: entry.status,
      issuer: entry.issuer, readyAt: entry.readyAt, expiresAt: entry.expiresAt }));
  const counts = {};
  for (const entry of [...services, ...retired]) {
    counts[entry.status] = (counts[entry.status] ?? 0) + 1;
  }
  return {
    at, mode: candidate ? 'candidate' : 'ready', serial: document.serial,
    services, retired, pendingOwners, counts,
  };
}
