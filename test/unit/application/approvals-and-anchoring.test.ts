import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ManageApprovals } from '../../../src/application/approvals/manage-approvals.js';
import { AuditAnchoring } from '../../../src/application/audit/audit-anchoring.js';
import { type AnchorSink } from '../../../src/application/ports/checkpoints.js';
import { Scopes } from '../../../src/domain/access/scopes.js';
import { hashToolArguments, type ApprovalRequest } from '../../../src/domain/approval/approval-request.js';
import { type SignedCheckpoint } from '../../../src/domain/audit/checkpoint.js';
import { AuthorizationError, ConflictError, NotFoundError } from '../../../src/domain/shared/errors.js';
import { FileAnchorSink, WebhookAnchorSink } from '../../../src/infrastructure/anchoring/anchor-sinks.js';
import { JoseCheckpointSigner } from '../../../src/infrastructure/crypto/jose-checkpoint-signer.js';
import { loadSigningKeys } from '../../../src/infrastructure/crypto/signing-keys.js';
import { MemoryAuditLog } from '../../../src/infrastructure/persistence/memory/memory-audit-log.js';
import { MemoryApprovalRepository } from '../../../src/infrastructure/persistence/memory/memory-repositories.js';
import { aPrincipal, FakeClock, SequentialIds, silentLogger } from '../../support/fixtures.js';

describe('ManageApprovals', () => {
  let clock: FakeClock;
  let audit: MemoryAuditLog;
  let approvals: MemoryApprovalRepository;
  let useCase: ManageApprovals;
  const olga = aPrincipal({ subject: 'usr_olga', roles: ['approver'] });

  const pending = (id: string, overrides: Partial<ApprovalRequest> = {}): ApprovalRequest => ({
    id,
    tenantId: 'tnt_a',
    toolName: 'finance.approve_payment',
    argumentsHash: hashToolArguments({ id }),
    argumentsPreview: { id },
    requester: { kind: 'user', subject: 'usr_carol', clientId: 'c1', displayName: 'Carol' },
    status: 'pending',
    createdAt: clock.now(),
    expiresAt: new Date(clock.now().getTime() + 60_000),
    ...overrides,
  });

  beforeEach(() => {
    clock = new FakeClock();
    audit = new MemoryAuditLog(clock, new SequentialIds());
    approvals = new MemoryApprovalRepository();
    useCase = new ManageApprovals({ approvals, audit, clock });
  });

  it('lista con el estado efectivo y filtra vencidas', async () => {
    await approvals.save(pending('apr_old', { expiresAt: new Date(clock.now().getTime() + 1_000) }));
    clock.advance(500);
    await approvals.save(pending('apr_new'));
    clock.advance(1_000);

    expect((await useCase.list(olga, { limit: 10 })).map((a) => [a.id, a.status])).toEqual([
      ['apr_new', 'pending'],
      ['apr_old', 'expired'],
    ]);
    expect((await useCase.list(olga, { status: 'pending', limit: 10 })).map((a) => a.id)).toEqual([
      'apr_new',
    ]);
    expect((await useCase.list(olga, { status: 'expired', limit: 10 })).map((a) => a.id)).toEqual([
      'apr_old',
    ]);
  });

  it('decide, audita y no permite decidir dos veces', async () => {
    await approvals.save(pending('apr_1'));
    const decided = await useCase.decide(olga, { approvalId: 'apr_1', decision: 'approve', note: 'ok' });
    expect(decided.status).toBe('approved');
    expect((await audit.query({ tenantId: 'tnt_a', limit: 1 }))[0]).toMatchObject({
      action: 'tool.approval_decided',
      outcome: 'success',
      actor: { id: 'usr_olga' },
      metadata: { approvalId: 'apr_1', decision: 'approve', requester: 'usr_carol', note: 'ok' },
    });
    await expect(useCase.decide(olga, { approvalId: 'apr_1', decision: 'reject' })).rejects.toBeInstanceOf(
      ConflictError,
    );
    expect((await useCase.get(olga, 'apr_1')).status).toBe('approved');
  });

  it('audita el intento de autoaprobación', async () => {
    await approvals.save(pending('apr_1', { requester: { ...pending('x').requester, subject: 'usr_olga' } }));
    await expect(useCase.decide(olga, { approvalId: 'apr_1', decision: 'approve' })).rejects.toMatchObject({
      reason: 'self_approval',
    });
    expect((await audit.query({ tenantId: 'tnt_a', limit: 1 }))[0]).toMatchObject({
      outcome: 'denied',
      reason: 'self_approval',
    });
  });

  it('exige rol aprobador y el scope approvals:write', async () => {
    const analyst = aPrincipal({ roles: ['analyst'] });
    await expect(useCase.list(analyst, { limit: 1 })).rejects.toMatchObject({ reason: 'not_approver' });
    const noScope = aPrincipal({ roles: ['approver'], scopes: new Set([Scopes.toolsCall]) });
    await expect(useCase.list(noScope, { limit: 1 })).rejects.toMatchObject({
      reason: 'missing_scope',
      requiredScope: Scopes.approvalsWrite,
    });
    await expect(useCase.get(olga, 'nope')).rejects.toBeInstanceOf(NotFoundError);
    await expect(useCase.decide(olga, { approvalId: 'nope', decision: 'approve' })).rejects.toBeInstanceOf(
      NotFoundError,
    );
  });

  it('si otra persona decidió en paralelo, responde conflicto', async () => {
    await approvals.save(pending('apr_1'));
    vi.spyOn(approvals, 'transition').mockResolvedValueOnce(false);
    await expect(useCase.decide(olga, { approvalId: 'apr_1', decision: 'approve' })).rejects.toBeInstanceOf(
      ConflictError,
    );
  });
});

describe('AuditAnchoring + JoseCheckpointSigner', () => {
  const admin = aPrincipal({ roles: ['admin'] });
  let clock: FakeClock;
  let audit: MemoryAuditLog;
  let published: SignedCheckpoint[][];
  let anchoring: AuditAnchoring;

  const append = (tenantId = 'tnt_a') =>
    audit.append({ tenantId, action: 'tool.call', outcome: 'success', actor: { type: 'system', id: 's' } });

  beforeEach(async () => {
    clock = new FakeClock();
    audit = new MemoryAuditLog(clock, new SequentialIds());
    published = [];
    const sink: AnchorSink = {
      name: 'test',
      publish: (batch) => {
        published.push([...batch]);
        return Promise.resolve();
      },
    };
    const signer = new JoseCheckpointSigner('https://gw.test', await loadSigningKeys());
    anchoring = new AuditAnchoring({ audit, signer, clock, logger: silentLogger, sink });
  });

  it('emite un checkpoint firmado que verifica mientras la cadena no cambie', async () => {
    await append();
    await append();
    const { checkpoint, jws } = await anchoring.issue(admin);
    expect(checkpoint).toMatchObject({ tenantId: 'tnt_a', sequence: 2 });

    await append(); // seguir escribiendo no invalida checkpoints anteriores
    expect(await anchoring.verify(admin, jws)).toMatchObject({ valid: true, checkpoint: { sequence: 2 } });
  });

  it('detecta una cadena reescrita aunque sea coherente', async () => {
    await append();
    const { jws } = await anchoring.issue(admin);
    audit.tamper('tnt_a', 1, { hash: 'f'.repeat(64) });
    expect(await anchoring.verify(admin, jws)).toMatchObject({ valid: false, problem: 'hash_mismatch' });
  });

  it('detecta un evento alterado que conserva su hash original', async () => {
    await append();
    const { jws } = await anchoring.issue(admin);
    audit.tamper('tnt_a', 1, { outcome: 'denied' });
    expect(await anchoring.verify(admin, jws)).toMatchObject({ valid: false, problem: 'chain_broken' });
  });

  it('rechaza firmas ajenas, checkpoints de otro tenant y eventos inexistentes', async () => {
    await append();
    await append('tnt_b');
    const foreign = new JoseCheckpointSigner('https://gw.test', await loadSigningKeys());
    const forged = await foreign.sign({ tenantId: 'tnt_a', sequence: 1, hash: 'x', issuedAt: clock.now() });
    expect(await anchoring.verify(admin, forged)).toEqual({ valid: false, problem: 'invalid_signature' });
    expect(await anchoring.verify(admin, 'no.es.jws')).toEqual({
      valid: false,
      problem: 'invalid_signature',
    });

    const otherAdmin = aPrincipal({ roles: ['admin'], tenantId: 'tnt_b' });
    const { jws: other } = await anchoring.issue(otherAdmin);
    expect(await anchoring.verify(admin, other)).toMatchObject({ valid: false, problem: 'other_tenant' });

    const signer = new JoseCheckpointSigner('https://gw.test', await loadSigningKeys());
    const local = new AuditAnchoring({ audit, signer, clock, logger: silentLogger });
    const future = await signer.sign({ tenantId: 'tnt_a', sequence: 99, hash: 'x', issuedAt: clock.now() });
    expect(await local.verify(admin, future)).toMatchObject({ valid: false, problem: 'event_missing' });
    await expect(local.issue(aPrincipal({ roles: ['admin'], tenantId: 'tnt_vacio' }))).rejects.toBeInstanceOf(
      NotFoundError,
    );
    await expect(local.issue(aPrincipal())).rejects.toBeInstanceOf(AuthorizationError);
    expect(await local.publishChanged()).toBe(0); // sin destino configurado
  });

  it('publica solo las cadenas que avanzaron', async () => {
    await append('tnt_a');
    await append('tnt_b');
    expect(await anchoring.publishChanged()).toBe(2);
    expect(await anchoring.publishChanged()).toBe(0);
    await append('tnt_b');
    expect(await anchoring.publishChanged()).toBe(1);
    expect(published.at(-1)?.map((c) => [c.checkpoint.tenantId, c.checkpoint.sequence])).toEqual([
      ['tnt_b', 2],
    ]);
  });
});

describe('destinos de anclaje', () => {
  const signed: SignedCheckpoint = {
    checkpoint: { tenantId: 't', sequence: 3, hash: 'abc', issuedAt: new Date('2026-01-01T00:00:00Z') },
    jws: 'h.p.s',
  };
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'anchors-'));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('FileAnchorSink añade una línea JSON por checkpoint', async () => {
    const path = join(dir, 'sub', 'anchors.jsonl');
    const sink = new FileAnchorSink(path);
    await sink.publish([signed]);
    await sink.publish([signed]);
    const lines = (await readFile(path, 'utf8')).trim().split('\n');
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0] ?? '')).toEqual({
      tenantId: 't',
      sequence: 3,
      hash: 'abc',
      issuedAt: '2026-01-01T00:00:00.000Z',
      jws: 'h.p.s',
    });
  });

  it('WebhookAnchorSink envía con bearer y falla si el colector no acepta', async () => {
    const fetchFn = vi.fn().mockResolvedValueOnce(new Response(null, { status: 204 }));
    const sink = new WebhookAnchorSink('https://siem.test/anchors', { token: 'tkn', fetchFn });
    await sink.publish([signed]);
    const [url, init] = fetchFn.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://siem.test/anchors');
    expect(init.headers).toMatchObject({ authorization: 'Bearer tkn' });
    expect(JSON.parse(init.body as string)).toMatchObject({ checkpoints: [{ sequence: 3 }] });

    fetchFn.mockResolvedValueOnce(new Response(null, { status: 500 }));
    await expect(sink.publish([signed])).rejects.toThrow(/500/);
  });
});
