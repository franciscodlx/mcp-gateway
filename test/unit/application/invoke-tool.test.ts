import { beforeEach, describe, expect, it, vi } from 'vitest';
import { type ToolInvoker } from '../../../src/application/ports/tool-invoker.js';
import { InvokeTool } from '../../../src/application/tools/invoke-tool.js';
import {
  ApprovalRequiredError,
  AuthorizationError,
  RateLimitExceededError,
  UpstreamError,
} from '../../../src/domain/shared/errors.js';
import { MemoryAuditLog } from '../../../src/infrastructure/persistence/memory/memory-audit-log.js';
import * as mem from '../../../src/infrastructure/persistence/memory/memory-repositories.js';
import { MemoryRateLimiter } from '../../../src/infrastructure/rate-limit/memory-rate-limiter.js';
import {
  aPrincipal,
  aRole,
  aTenant,
  aTool,
  FakeClock,
  SequentialIds,
  silentLogger,
} from '../../support/fixtures.js';

describe('InvokeTool', () => {
  const ctx = { requestId: 'req-1', ip: '10.0.0.1' };
  let clock: FakeClock;
  let audit: MemoryAuditLog;
  let tenants: mem.MemoryTenantRepository;
  let catalog: mem.MemoryToolCatalogRepository;
  let upstreams: mem.MemoryUpstreamRepository;
  let approvals: mem.MemoryApprovalRepository;
  let invoker: { listTools: ReturnType<typeof vi.fn>; callTool: ReturnType<typeof vi.fn> };
  let useCase: InvokeTool;
  const analyst = aPrincipal({ roles: ['analyst'] });

  beforeEach(async () => {
    clock = new FakeClock();
    audit = new MemoryAuditLog(clock, new SequentialIds());
    tenants = new mem.MemoryTenantRepository();
    catalog = new mem.MemoryToolCatalogRepository();
    upstreams = new mem.MemoryUpstreamRepository();
    approvals = new mem.MemoryApprovalRepository();
    const roles = new mem.MemoryRoleRepository();
    invoker = {
      listTools: vi.fn(),
      callTool: vi.fn().mockResolvedValue({ content: [{ type: 'text', text: 'ok' }] }),
    };

    await tenants.save(
      aTenant({
        quotas: {
          tenant: { capacity: 100, refillPerMinute: 100 },
          perUser: { capacity: 100, refillPerMinute: 100 },
          perTool: [{ pattern: 'hr.*', rule: { capacity: 2, refillPerMinute: 2 } }],
        },
      }),
    );
    await roles.save(aRole('analyst', [{ pattern: 'hr.*', effect: 'allow' }]));
    await catalog.save(aTool());
    await upstreams.save({
      id: 'ups_hr',
      tenantId: 'tnt_a',
      namespace: 'hr',
      displayName: 'HR',
      url: 'http://hr.internal/mcp',
      enabled: true,
      headers: {},
      defaultRiskLevel: 'low',
      riskOverrides: {},
      timeoutMs: 1000,
    });

    useCase = new InvokeTool({
      tenants,
      catalog,
      roles,
      upstreams,
      approvals,
      rateLimiter: new MemoryRateLimiter(clock),
      invoker: invoker as unknown as ToolInvoker,
      audit,
      clock,
      ids: new SequentialIds(),
      logger: silentLogger,
      approvalTtlSeconds: 600,
    });
  });

  const lastEvent = async () => (await audit.query({ tenantId: 'tnt_a', limit: 1 }))[0];

  it('invoca el upstream con el nombre remoto y propaga la identidad', async () => {
    const result = await useCase.execute(
      analyst,
      { toolName: 'hr.search_employees', arguments: { query: 'ana' } },
      ctx,
    );

    expect(result.content).toEqual([{ type: 'text', text: 'ok' }]);
    expect(invoker.callTool).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'ups_hr' }),
      'search_employees',
      { query: 'ana' },
      expect.objectContaining({ principal: analyst, requestId: 'req-1' }),
    );
    expect(await lastEvent()).toMatchObject({
      action: 'tool.call',
      outcome: 'success',
      resource: 'hr.search_employees',
    });
  });

  it('niega y audita sin tocar el upstream si no hay permiso', async () => {
    await expect(
      useCase.execute(aPrincipal(), { toolName: 'hr.search_employees', arguments: {} }, ctx),
    ).rejects.toBeInstanceOf(AuthorizationError);
    expect(invoker.callTool).not.toHaveBeenCalled();
    expect(await lastEvent()).toMatchObject({ outcome: 'denied', reason: 'no_matching_grant' });
  });

  it('trata igual una herramienta inexistente (no revela el catálogo)', async () => {
    await expect(
      useCase.execute(analyst, { toolName: 'hr.nope', arguments: {} }, ctx),
    ).rejects.toBeInstanceOf(AuthorizationError);
    expect(await lastEvent()).toMatchObject({ outcome: 'denied', reason: 'unknown_tool' });
  });

  it('aplica la cuota por herramienta y la recupera con el tiempo', async () => {
    const call = () => useCase.execute(analyst, { toolName: 'hr.search_employees', arguments: {} }, ctx);
    await call();
    await call();
    const error = await call().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(RateLimitExceededError);
    expect((error as RateLimitExceededError).retryAfterMs).toBe(30_000);
    expect(await lastEvent()).toMatchObject({ outcome: 'rate_limited', reason: 'quota_tool' });

    clock.advance(30_000);
    await expect(call()).resolves.toBeDefined();
  });

  it('niega a un tenant suspendido', async () => {
    await tenants.save(aTenant({ status: 'suspended' }));
    await expect(
      useCase.execute(analyst, { toolName: 'hr.search_employees', arguments: {} }, ctx),
    ).rejects.toMatchObject({ reason: 'tenant_suspended' });
  });

  it('redacta argumentos sensibles en la auditoría', async () => {
    await useCase.execute(
      analyst,
      { toolName: 'hr.search_employees', arguments: { query: 'x', apiKey: 's3cr3t' } },
      ctx,
    );
    expect((await lastEvent())?.metadata).toMatchObject({ arguments: { query: 'x', apiKey: '[REDACTED]' } });
  });

  it('envuelve fallos del upstream y los audita como error', async () => {
    invoker.callTool.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    await expect(
      useCase.execute(analyst, { toolName: 'hr.search_employees', arguments: {} }, ctx),
    ).rejects.toBeInstanceOf(UpstreamError);
    expect(await lastEvent()).toMatchObject({ outcome: 'error', reason: 'upstream_failure' });
  });

  describe('aprobación humana (four-eyes)', () => {
    const args = { invoiceId: 'INV-1' };
    const call = (a: Record<string, unknown> = args) =>
      useCase.execute(analyst, { toolName: 'hr.search_employees', arguments: a }, ctx);
    const approve = async (id: string) => {
      const request = await approvals.findById('tnt_a', id);
      if (!request) throw new Error('no existe');
      await approvals.transition({ ...request, status: 'approved' }, 'pending');
    };

    beforeEach(async () => {
      await catalog.save(aTool({ requiresApproval: true }));
    });

    it('no ejecuta: crea una solicitud y la reutiliza en reintentos', async () => {
      const first = (await call().catch((e: unknown) => e)) as ApprovalRequiredError;
      expect(first).toBeInstanceOf(ApprovalRequiredError);
      const again = (await call().catch((e: unknown) => e)) as ApprovalRequiredError;
      expect(again.approvalId).toBe(first.approvalId);
      expect(invoker.callTool).not.toHaveBeenCalled();
      expect(await lastEvent()).toMatchObject({
        action: 'tool.approval_requested',
        outcome: 'pending',
        metadata: { approvalId: first.approvalId, reused: true },
      });
    });

    it('una vez aprobada ejecuta exactamente una vez', async () => {
      const { approvalId } = (await call().catch((e: unknown) => e)) as ApprovalRequiredError;
      await approve(approvalId);

      await expect(call()).resolves.toBeDefined();
      expect(invoker.callTool).toHaveBeenCalledTimes(1);
      expect(await lastEvent()).toMatchObject({ outcome: 'success', metadata: { approvalId } });
      expect((await approvals.findById('tnt_a', approvalId))?.status).toBe('consumed');

      const next = (await call().catch((e: unknown) => e)) as ApprovalRequiredError;
      expect(next).toBeInstanceOf(ApprovalRequiredError);
      expect(next.approvalId).not.toBe(approvalId);
    });

    it('la aprobación queda ligada a los argumentos exactos', async () => {
      const { approvalId } = (await call().catch((e: unknown) => e)) as ApprovalRequiredError;
      await approve(approvalId);
      await expect(call({ invoiceId: 'INV-2' })).rejects.toBeInstanceOf(ApprovalRequiredError);
      expect(invoker.callTool).not.toHaveBeenCalled();
    });

    it('una aprobación vencida ya no sirve', async () => {
      const { approvalId } = (await call().catch((e: unknown) => e)) as ApprovalRequiredError;
      await approve(approvalId);
      clock.advance(601_000);
      const error = (await call().catch((e: unknown) => e)) as ApprovalRequiredError;
      expect(error.approvalId).not.toBe(approvalId);
      expect(invoker.callTool).not.toHaveBeenCalled();
    });
  });
});
