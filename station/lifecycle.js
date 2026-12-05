import { verifyPolicy } from '../policy/document.js';
import {
  attestationMap, commitments, serviceReport, verifyAttestation, verifyWithdrawal,
  withdrawalMap,
} from '../policy/readiness.js';
import { check, fields, integer, MAX_SERIAL } from '../policy/shape.js';
import { recordChange } from './repository.js';

function revision(q, serial) {
  return q.get('SELECT * FROM revisions WHERE serial = ?', serial);
}

export function storedRevision(q, serial, station, key) {
  if (serial === null) {
    return null;
  }
  const raw = revision(q, serial);
  check(raw, 'revision_missing', 'Registered revision is missing');
  const verified = verifyPolicy(JSON.parse(raw.signed), key, station);
  check(verified.digest === raw.digest && verified.document.serial === serial,
    'revision_integrity', 'Stored policy differs from its pinned digest');
  return verified;
}

export function verifiedActive(q, identity, serial) {
  return storedRevision(q, serial, identity.name, identity.key);
}

export function readinessPlan(q, serial, digest, document = null) {
  const row = revision(q, serial);
  const rows = q.all(`SELECT * FROM readiness_attestations WHERE serial = ? AND policy_digest = ?
    ORDER BY ready_at, digest`, serial, digest);
  const stops = q.all(`SELECT * FROM readiness_withdrawals WHERE serial = ? AND policy_digest = ?
    ORDER BY registered_at, digest`, serial, digest);
  const carried = q.all('SELECT * FROM carry_commitments WHERE serial = ? ORDER BY profile, name', serial);
  return {
    readiness: Boolean(row?.readiness),
    serial,
    digest,
    ...(document ? { from: document.notBefore, until: document.notAfter } : {}),
    attestations: attestationMap(rows),
    withdrawals: withdrawalMap(stops),
    legacy: new Map(carried.map((entry) => [entry.profile + '/' + entry.name, {
      profile: entry.profile, name: entry.name,
      addresses: JSON.parse(entry.addresses), ttl: entry.ttl, until: entry.until,
    }])),
  };
}

export function stage(q, identity, raw, now, { readiness = false } = {}) {
  const verified = verifyPolicy(raw, identity.key, identity.name);
  const { serial, notAfter } = verified.document;
  return q.write(() => {
    const state = q.station();
    const prior = revision(q, serial);
    if (prior) {
      check(prior.digest === verified.digest, 'serial_conflict', 'Serial already belongs to another policy');
      return { serial, digest: prior.digest, staged: state.staged === serial, existing: true,
        readiness: Boolean(prior.readiness) };
    }
    check(serial > state.high_water, 'serial_regression', 'Policy is below the accepted serial watermark');
    check(now >= state.last_change, 'clock_regression', 'Time precedes the last policy change');
    check(now < notAfter, 'policy_expired', 'Cannot stage an expired policy');
    q.run(`INSERT INTO revisions(serial, digest, signed, staged_at, readiness)
      VALUES (?, ?, ?, ?, ?)`, serial, verified.digest,
      JSON.stringify({ document: verified.document, signature: verified.signature }), now,
      readiness ? 1 : 0);
    q.run('UPDATE station SET staged = ?, high_water = ?, last_change = ? WHERE singleton = 1',
      serial, serial, now);
    recordChange(q, now, 'staged', serial, state.staged, { digest: verified.digest });
    return { serial, digest: verified.digest, staged: true, existing: false, readiness };
  });
}

function positive(value, place) {
  return integer(value, 1, MAX_SERIAL, place);
}

function readinessRevision(q, identity, serial, now) {
  const state = q.station();
  const raw = revision(q, serial);
  check(raw, 'revision_missing', 'Registered revision is missing');
  const verified = storedRevision(q, serial, identity.name, identity.key);
  const governing = state.staged === serial
    || (state.active === serial && Boolean(raw.readiness));
  check(governing, 'readiness_not_governed',
    'Only a staged revision or an already readiness-governed active revision accepts readiness facts');
  check(now >= state.last_change, 'clock_regression', 'Time precedes the last policy change');
  return { state, raw, verified };
}

function verifyWithFirst(keys, verify, raw, station) {
  check(keys.length > 0, 'missing_readiness_key', 'Configure at least one readiness public key');
  let failure;
  for (const key of keys) {
    try {
      return verify(raw, key, station);
    } catch (error) {
      failure ??= error;
    }
  }
  throw failure;
}

export function attest(q, identity, keys, raw, now) {
  const verified = verifyWithFirst(keys, verifyAttestation, raw, identity.name);
  const { document } = verified;
  return q.write(() => {
    const { state, raw: storedRaw, verified: policy } = readinessRevision(
      q, identity, document.serial, now);
    check(document.policyDigest === policy.digest, 'readiness_digest',
      'Readiness evidence does not belong to the stored candidate policy');
    check(now >= document.issuedAt, 'readiness_future', 'Readiness evidence is issued after the station clock');
    check(now < document.expiresAt, 'readiness_expired', 'Cannot register lapsed readiness evidence');
    const record = policy.document.records.find((entry) =>
      entry.profile === document.profile && entry.name === document.name);
    check(record, 'readiness_unlisted', 'Readiness evidence names a service absent from the candidate policy');
    check(document.addresses.every((address) => record.addresses.includes(address)),
      'readiness_address', 'Readiness addresses do not match the candidate service address set');
    const stopped = q.get('SELECT digest FROM readiness_withdrawals WHERE attestation = ?',
      verified.digest);
    check(!stopped, 'service_stopped', 'This confirmation was retracted; a stopped ticket cannot be replayed');
    const same = q.get('SELECT digest FROM readiness_attestations WHERE digest = ?',
      verified.digest);
    if (same) {
      return { serial: document.serial, digest: verified.digest, profile: document.profile,
        name: document.name, status: 'registered', replay: true };
    }
    q.run(`INSERT INTO readiness_attestations
      (digest, serial, policy_digest, profile, name, addresses, ready_at, expires_at,
       issued_at, issuer, registered_at, signed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    verified.digest, document.serial, document.policyDigest, document.profile, document.name,
    JSON.stringify(document.addresses), document.readyAt, document.expiresAt,
    document.issuedAt, document.issuer, now, JSON.stringify(raw));
    if (!storedRaw.readiness) {
      q.run('UPDATE revisions SET readiness = 1 WHERE serial = ?', document.serial);
    }
    q.run('UPDATE station SET last_change = ? WHERE singleton = 1', now);
    recordChange(q, now, 'attested', document.serial, state.staged ?? state.active, {
      digest: verified.digest, profile: document.profile, name: document.name,
      addresses: document.addresses, readyAt: document.readyAt, expiresAt: document.expiresAt,
      issuer: document.issuer,
    });
    return { serial: document.serial, digest: verified.digest, profile: document.profile,
      name: document.name, status: 'registered', replay: false };
  });
}

export function stop(q, identity, keys, raw, now) {
  const verified = verifyWithFirst(keys, verifyWithdrawal, raw, identity.name);
  const { document } = verified;
  return q.write(() => {
    const { state } = readinessRevision(q, identity, document.serial, now);
    check(now >= document.at, 'readiness_future', 'Withdrawal time is after the station clock');
    const evidence = q.get('SELECT * FROM readiness_attestations WHERE digest = ?',
      document.attestation);
    check(evidence && evidence.serial === document.serial
      && evidence.policy_digest === document.policyDigest
      && evidence.profile === document.profile && evidence.name === document.name,
    'unknown_attestation', 'Withdrawal does not refer to a registered readiness confirmation');
    const prior = q.get('SELECT * FROM readiness_withdrawals WHERE attestation = ?',
      document.attestation);
    if (prior) {
      check(prior.digest === verified.digest, 'already_withdrawn',
        'The confirmation already carries a different withdrawal');
      return { serial: document.serial, attestation: document.attestation, replay: true };
    }
    q.run(`INSERT INTO readiness_withdrawals
      (digest, serial, policy_digest, profile, name, attestation, reason, issuer,
       stopped_at, registered_at, signed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    verified.digest, document.serial, document.policyDigest, document.profile, document.name,
    document.attestation, document.reason, document.issuer, document.at, now, JSON.stringify(raw));
    q.run('UPDATE station SET last_change = ? WHERE singleton = 1', now);
    recordChange(q, now, 'attestation-withdrawn', document.serial, state.staged ?? state.active, {
      digest: verified.digest, attestation: document.attestation, reason: document.reason,
      profile: document.profile, name: document.name, issuer: document.issuer,
    });
    return { serial: document.serial, attestation: document.attestation,
      reason: document.reason, replay: false };
  });
}

export function activate(q, identity, options, now) {
  fields(options, ['serial', 'expectedActive'], 'activation');
  const serial = positive(options.serial, 'serial');
  if (options.expectedActive !== null) {
    positive(options.expectedActive, 'expectedActive');
  }
  return q.write(() => {
    const state = q.station();
    if (state.active === serial) {
      const verified = verifiedActive(q, identity, serial);
      return { serial, digest: verified.digest, replay: true, readiness: Boolean(revision(q, serial).readiness) };
    }
    check(state.active === options.expectedActive, 'active_changed', 'Active policy changed');
    check(state.staged === serial, 'not_staged', 'Policy is not the current staged revision');
    check(now >= state.last_change, 'clock_regression', 'Time precedes the last policy change');
    const verified = storedRevision(q, serial, identity.name, identity.key);
    check(verified.document.notBefore <= now && now < verified.document.notAfter,
      'activation_window', 'Policy is outside its effective window');
    const readiness = Boolean(revision(q, serial).readiness);
    const baseline = state.active === null ? [] : commitments(
      storedRevision(q, state.active, identity.name, identity.key).document,
      readinessPlan(q, state.active, verifiedActive(q, identity, state.active).digest), now);
    q.run('DELETE FROM carry_commitments WHERE serial = ?', serial);
    for (const entry of baseline) {
      q.run(`INSERT INTO carry_commitments(serial, profile, name, addresses, ttl, until)
        VALUES (?, ?, ?, ?, ?, ?)`, serial, entry.profile, entry.name,
      JSON.stringify(entry.addresses), entry.ttl, entry.until);
    }
    q.run('UPDATE station SET active = ?, staged = NULL, last_change = ? WHERE singleton = 1', serial, now);
    recordChange(q, now, 'activated', serial, state.active, {
      digest: verified.digest, readiness, carried: baseline.length,
    });
    return { serial, digest: verified.digest, replay: false, readiness, carry: baseline.length };
  });
}

export function withdraw(q, options, now) {
  fields(options, ['serial', 'reason'], 'withdrawal');
  const serial = positive(options.serial, 'serial');
  check(['operator-stop', 'event-ended', 'configuration-error'].includes(options.reason),
    'invalid_reason', 'Choose a supported withdrawal reason');
  return q.write(() => {
    const state = q.station();
    if (state.active !== serial) {
      const last = q.get(`SELECT details FROM changes WHERE serial = ? AND operation = 'withdrawn'`, serial);
      check(state.active === null && last && JSON.parse(last.details).reason === options.reason,
        'active_changed', 'Requested revision is not active');
      return { serial, replay: true };
    }
    check(now >= state.last_change, 'clock_regression', 'Time precedes the last policy change');
    q.run('UPDATE station SET active = NULL, last_change = ? WHERE singleton = 1', now);
    recordChange(q, now, 'withdrawn', serial, serial, { reason: options.reason });
    return { serial, replay: false };
  });
}

export function information(q, identity, now) {
  return q.read(() => {
    const state = q.station();
    const active = verifiedActive(q, identity, state.active);
    const waiting = storedRevision(q, state.staged, identity.name, identity.key);
    return {
      name: identity.name,
      signer: state.signer,
      evaluatedAt: now,
      highWater: state.high_water,
      active: active && {
        serial: state.active, digest: active.digest, until: active.document.notAfter,
        status: now >= active.document.notAfter ? 'expired' : now < active.document.notBefore
          ? 'not-yet-valid' : 'current',
        readiness: Boolean(revision(q, state.active)?.readiness),
      },
      staged: waiting && {
        serial: waiting.document.serial, digest: waiting.digest, notBefore: waiting.document.notBefore,
        notAfter: waiting.document.notAfter, expired: now >= waiting.document.notAfter,
        readiness: Boolean(revision(q, state.staged)?.readiness),
        attestations: readinessLedgerCount(q, state.staged, waiting.digest, 'readiness_attestations'),
        withdrawals: readinessLedgerCount(q, state.staged, waiting.digest, 'readiness_withdrawals'),
      },
    };
  });
}

function readinessLedgerCount(q, serial, digest, table) {
  const row = q.get(`SELECT count(*) AS n FROM ${table} WHERE serial = ? AND policy_digest = ?`,
    serial, digest);
  return row.n;
}

export function expire(q, identity, serial, now) {
  return q.write(() => {
    const state = q.station();
    if (state.active !== serial || state.last_change > now) {
      return false;
    }
    const verified = verifiedActive(q, identity, serial);
    if (now < verified.document.notAfter) {
      return false;
    }
    q.run('UPDATE station SET active = NULL, last_change = ? WHERE singleton = 1', now);
    recordChange(q, now, 'expired', serial, serial, { endedAt: verified.document.notAfter });
    return true;
  });
}

export function compareRevisions(q, identity, at) {
  return q.read(() => {
    const state = q.station();
    const before = storedRevision(q, state.active, identity.name, identity.key);
    const after = storedRevision(q, state.staged, identity.name, identity.key);
    check(after, 'not_staged', 'No candidate is currently staged');
    const beforePlan = before && readinessPlan(q, before.document.serial, before.digest,
      before.document);
    const afterPlan = readinessPlan(q, after.document.serial, after.digest, after.document);
    afterPlan.legacy = carryView(before?.document ?? null, beforePlan);
    return { at, before: before?.document ?? null, after: after.document, beforePlan, afterPlan };
  });
}

function carryView(before, beforePlan) {
  const carried = new Map(beforePlan?.legacy ?? []);
  if (before && beforePlan) {
    for (const entry of commitments(before, beforePlan, beforePlan.from ?? before.notBefore)) {
      if (!carried.has(entry.profile + '/' + entry.name)) {
        carried.set(entry.profile + '/' + entry.name, entry);
      }
    }
  }
  return carried;
}

export function exposureReport(q, identity, at) {
  return q.read(() => {
    const state = q.station();
    const active = storedRevision(q, state.active, identity.name, identity.key);
    const waiting = storedRevision(q, state.staged, identity.name, identity.key);
    const activePlan = active && readinessPlan(q, state.active, active.digest, active.document);
    const stagedPlan = waiting && readinessPlan(q, state.staged, waiting.digest, waiting.document);
    return {
      at, activeSerial: state.active, stagedSerial: state.staged,
      active: active && serviceReport(active.document, activePlan, at),
      staged: waiting && serviceReport(waiting.document, stagedPlan, at, { candidate: true }),
    };
  });
}

export function describeRevision(q, identity, serial, now) {
  return q.read(() => {
    const row = q.station();
    const verified = storedRevision(q, serial, identity.name, identity.key);
    const activities = q.all(`
      SELECT operation, at FROM changes WHERE serial = ? ORDER BY id`, serial);
    const { document } = verified;
    const lifecycle = row.active === serial ? 'active' : row.staged === serial ? 'staged' : 'historical';
    const plan = readinessPlan(q, serial, verified.digest);
    const ledger = {
      readiness: plan.readiness,
      attestations: [...plan.attestations.values()].reduce((sum, list) => sum + list.length, 0),
      withdrawals: [...plan.withdrawals.values()].reduce((sum, list) => sum + list.length, 0),
      carried: plan.legacy.size,
    };
    return {
      station: identity.name,
      serial,
      digest: verified.digest,
      window: { startsAt: document.notBefore, endsAt: document.notAfter },
      eligibleNow: now >= document.notBefore && now < document.notAfter && lifecycle !== 'historical',
      lifecycle,
      ledger,
      profiles: document.profiles.map(({ id, zones }) => ({
        id, zones,
        records: document.records.filter((entry) => entry.profile === id).length,
      })),
      activities: activities.map(({ operation, at }) => ({ operation, at })),
    };
  });
}
