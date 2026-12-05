import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { signAttestation, signWithdrawal } from '../policy/readiness.js';
import { BOARD, CHECKIN, lab, NAME, policy, STAFF, START, VISITOR } from './sample.js';

const QUERY = { name: BOARD, type: 1, klass: 1 };
const CHECK = { name: CHECKIN, type: 1, klass: 1 };

function ready(t, options = {}) {
  const keys = generateKeyPairSync('ed25519');
  const y = lab(t);
  y.reopen({ readinessKeys: [keys.publicKey], ...options });
  function candidate(serial, extra = {}) {
    return policy(serial, { notBefore: START, notAfter: START + 120_000, ...extra });
  }
  function attest({ serial, profile, name, addresses, readyAt, expiresAt,
    issuedAt = START + 10_000, issuer = 'ops-desk' }) {
    const evidence = signAttestation({
      version: 1, kind: 'readiness', station: NAME, profile, name, serial,
      policyDigest: digest, addresses, readyAt, expiresAt, issuedAt, issuer,
    }, keys.privateKey);
    return y.station.attest(evidence);
  }
  function stop({ attestation, serial, profile, name, reason = 'service-stopped',
    at, issuer = 'ops-desk' }) {
    const evidence = signWithdrawal({
      version: 1, kind: 'readiness-withdrawal', station: NAME, profile,
      name, serial, policyDigest: digest, attestation, issuer, reason, at,
    }, keys.privateKey);
    return y.station.stop(evidence);
  }
  let digest = null;
  function stage(serial, extra) {
    digest = y.station.stage(y.envelope(candidate(serial, extra))).digest;
    return digest;
  }
  return { y, keys, stage, attest, stop, get digest() { return digest; } };
}

test('a candidate becomes answerable per service only through matching readiness facts', (t) => {
  const z = ready(t);
  assert.equal(z.y.station.status().active.serial, 1);
  z.y.time(START + 10_000);
  z.stage(2);
  assert.equal(z.y.station.resolve(VISITOR, QUERY, 'udp').addresses[0], '192.0.2.10');
  const pending = z.y.station.preview(START + 15_000);
  const before = pending.readiness.candidate.services.find((entry) =>
    entry.profile === VISITOR && entry.name === BOARD);
  assert.equal(before.status, 'carrying');
  assert.deepEqual(before.addresses, ['192.0.2.10']);
  z.attest({ serial: 2, profile: VISITOR, name: BOARD, addresses: ['192.0.2.20'],
    readyAt: START + 14_000, expiresAt: START + 80_000 });
  const covered = z.y.station.preview(START + 15_000);
  const line = covered.readiness.candidate.services.find((entry) =>
    entry.profile === VISITOR && entry.name === BOARD);
  assert.equal(line.status, 'enabled');
  assert.deepEqual(line.addresses, ['192.0.2.20']);
  assert.equal(covered.readiness.candidate.counts.carrying, 2);
  assert.equal(covered.recordChanges.find((entry) => entry.name === BOARD).reachable.after.length, 1);
  assert.equal(z.y.station.status().active.serial, 1);
});

test('activation carries only live old commitments and pending services stay unavailable', (t) => {
  const z = ready(t);
  z.y.time(START + 10_000);
  const extra = { records: [...policy(2, { notBefore: START, notAfter: START + 120_000 }).records,
    { profile: STAFF, name: 'annex.staff.event.test', ttl: 40, startsAt: START,
      endsAt: START + 110_000, addresses: ['192.0.2.77'] }] };
  z.stage(2, extra);
  z.attest({ serial: 2, profile: VISITOR, name: BOARD, addresses: ['192.0.2.20'],
    readyAt: START + 14_000, expiresAt: START + 80_000 });
  const result = z.y.station.activate({ serial: 2, expectedActive: 1 });
  assert.equal(result.readiness, true);
  z.y.time(START + 15_000);
  assert.deepEqual(z.y.station.resolve(VISITOR, QUERY, 'udp').addresses, ['192.0.2.20']);
  const carried = z.y.station.resolve(STAFF, QUERY, 'udp');
  assert.deepEqual(carried.addresses, ['192.0.2.11']);
  assert.equal(carried.reason, 'answer-legacy');
  const stillPending = z.y.station.resolve(STAFF,
    { name: 'annex.staff.event.test', type: 1, klass: 1 }, 'udp');
  assert.equal(stillPending.reason, 'service-pending');
  assert.equal(stillPending.rcode, 3);
});

test('late readiness does not inherit an earlier same-name confirmation and a retraction closes the boundary', (t) => {
  const z = ready(t);
  z.y.time(START + 10_000);
  z.stage(2);
  z.attest({ serial: 2, profile: VISITOR, name: BOARD, addresses: ['192.0.2.20'],
    readyAt: START + 14_000, expiresAt: START + 80_000 });
  z.attest({ serial: 2, profile: VISITOR, name: BOARD, addresses: ['192.0.2.20'],
    readyAt: START + 20_000, expiresAt: START + 80_000 });
  const early = z.y.station.exposure(START + 16_000);
  const enabled = early.staged.services.find((entry) =>
    entry.profile === VISITOR && entry.name === BOARD);
  assert.equal(enabled.readyAt, START + 14_000);
  assert.deepEqual(enabled.addresses, ['192.0.2.20']);
  assert.ok(enabled.expiresAt === START + 80_000);
});

test('a stopped ticket cannot be replayed into service and the candidate records it', (t) => {
  const z = ready(t);
  z.y.time(START + 10_000);
  z.stage(2);
  const first = z.attest({ serial: 2, profile: VISITOR, name: BOARD, addresses: ['192.0.2.20'],
    readyAt: START + 14_000, expiresAt: START + 80_000 });
  z.y.time(START + 16_000);
  z.stop({ attestation: first.digest, serial: 2, profile: VISITOR, name: BOARD,
    at: START + 13_000, reason: 'address-changed' });
  const report = z.y.station.exposure(START + 18_000);
  const line = report.staged.services.find((entry) =>
    entry.profile === VISITOR && entry.name === BOARD);
  assert.equal(line.status, 'withdrawn');
  assert.equal(line.withdrawal.reason, 'address-changed');
  assert.throws(() => z.attest({ serial: 2, profile: VISITOR, name: BOARD,
    addresses: ['192.0.2.20'], readyAt: START + 14_000, expiresAt: START + 80_000 }),
  { code: 'service_stopped' });
});

test('evidence must match name, profile, candidate digest and actual candidate addresses', (t) => {
  const z = ready(t);
  z.y.time(START + 10_000);
  z.stage(2);
  assert.throws(() => z.attest({ serial: 2, profile: VISITOR, name: BOARD,
    addresses: ['192.0.2.99'], readyAt: START + 11_000, expiresAt: START + 80_000,
    issuedAt: START + 10_000 }), { code: 'readiness_address' });
  assert.throws(() => z.attest({ serial: 2, profile: VISITOR, name: BOARD,
    addresses: ['192.0.2.10'], readyAt: START + 11_000, expiresAt: START + 80_000,
    issuedAt: START + 10_000 }), { code: 'readiness_address' });
  assert.throws(() => z.attest({ serial: 2, profile: STAFF, name: 'wrong.staff.event.test',
    addresses: ['192.0.2.11'], readyAt: START + 11_000, expiresAt: START + 80_000,
    issuedAt: START + 10_000 }), { code: 'readiness_unlisted' });
  assert.throws(() => z.y.station.attest({ document: {}, signature: 'x' }),
  { code: 'invalid_shape' });
});

test('a timely confirmation still answers after a later withdrawal of its successor', (t) => {
  const z = ready(t);
  z.y.time(START + 10_000);
  z.stage(2);
  const timely = z.attest({ serial: 2, profile: VISITOR, name: BOARD,
    addresses: ['192.0.2.20'], readyAt: START + 11_000, expiresAt: START + 80_000 });
  const late = z.attest({ serial: 2, profile: VISITOR, name: BOARD,
    addresses: ['192.0.2.20'], readyAt: START + 20_000, expiresAt: START + 80_000 });
  z.y.station.activate({ serial: 2, expectedActive: 1 });
  z.y.time(START + 12_000);
  assert.deepEqual(z.y.station.resolve(VISITOR, QUERY, 'udp').addresses, ['192.0.2.20']);
  z.stop({ attestation: late.digest, serial: 2, profile: VISITOR, name: BOARD,
    at: START + 12_000, reason: 'service-stopped' });
  assert.equal(z.y.station.exposure(START + 13_000).active.services
    .find((entry) => entry.profile === VISITOR && entry.name === BOARD).status, 'enabled');
  assert.equal(timely.replay, false);
});

test('a carried promise keeps its own boundary and pending owner harvests who is not ready', (t) => {
  const z = ready(t);
  z.y.time(START + 10_000);
  z.stage(2);
  z.y.station.activate({ serial: 2, expectedActive: 1 });
  z.y.time(START + 11_000);
  const report = z.y.station.exposure(START + 11_000);
  assert.equal(report.active.services.find((entry) =>
    entry.profile === VISITOR && entry.name === BOARD).status, 'carrying');
  assert.deepEqual(report.active.pendingOwners.map((entry) => [entry.profile, entry.name, entry.status]),
    [['staff', BOARD, 'carrying'], ['staff', CHECKIN, 'carrying'], ['visitor', BOARD, 'carrying']]);
  z.y.time(START + 11_000 + 5000);
  assert.equal(z.y.station.resolve(VISITOR, QUERY, 'udp').reason, 'answer-legacy');
  assert.equal(z.y.station.resolve(VISITOR, QUERY, 'udp').until, START + 120_000);
});
