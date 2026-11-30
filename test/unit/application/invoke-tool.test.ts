import { beforeEach, describe, expect, it, vi } from 'vitest';
import { type ToolInvoker } from '../../../src/application/ports/tool-invoker.js';
import { InvokeTool } from '../../../src/application/tools/invoke-tool.js';
import {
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
  let invoker: { listTools: ReturnType<typeof vi.fn>; callTool: ReturnType<typeof vi.fn> };
  let useCase: InvokeTool;
  const analyst = aPrincipal({ roles: ['analyst'] });

  beforeEach(async () => {
    clock = new FakeClock();
    audit = new MemoryAuditLog(clock, new SequentialIds());
    tenants = new mem.MemoryTenantRepository();
    catalog = new mem.MemoryToolCatalogRepository();
    upstreams = new mem.MemoryUpstreamRepository();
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
      rateLimiter: new MemoryRateLimiter(clock),
      invoker: invoker as unknown as ToolInvoker,
      audit,
      clock,
      logger: silentLogger,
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
});
