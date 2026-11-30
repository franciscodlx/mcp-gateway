import { describe, expect, it } from 'vitest';
import {
  assertValidIdentityProvider,
  externalIdOf,
  isEmailDomainAllowed,
  mapGroupsToRoles,
  resolveSsoUser,
  type ExternalIdentity,
} from '../../../src/domain/identity/identity-provider.js';
import { type User } from '../../../src/domain/identity/user.js';
import { ValidationError } from '../../../src/domain/shared/errors.js';
import { anIdp } from '../../support/fixtures.js';

const identity = (overrides: Partial<ExternalIdentity> = {}): ExternalIdentity => ({
  issuer: 'https://idp.test',
  subject: 'sub-1',
  email: 'Ana@Acme.test',
  emailVerified: true,
  groups: ['hr'],
  ...overrides,
});

const aUser = (overrides: Partial<User> = {}): User => ({
  id: 'usr_1',
  tenantId: 'tnt_a',
  email: 'ana@acme.test',
  displayName: 'Ana',
  status: 'active',
  roles: [],
  grants: [],
  ...overrides,
});

describe('IdP corporativo (dominio)', () => {
  it('traduce grupos a roles sin duplicados e ignora grupos sin mapeo', () => {
    expect(mapGroupsToRoles(anIdp(), ['fin', 'hr', 'otro'])).toEqual(['finance-analyst', 'hr-analyst']);
  });

  it('filtra por dominio de correo (sin lista, acepta cualquiera)', () => {
    expect(isEmailDomainAllowed(anIdp(), 'x@ACME.test')).toBe(true);
    expect(isEmailDomainAllowed(anIdp(), 'x@evil.test')).toBe(false);
    expect(isEmailDomainAllowed(anIdp({ allowedEmailDomains: [] }), 'x@evil.test')).toBe(true);
  });

  it('prefiere el vínculo por sub; si no, correo verificado; si no, alta JIT', () => {
    const linked = aUser({ externalId: externalIdOf(identity()) });
    expect(resolveSsoUser(anIdp(), identity(), linked, null)).toEqual({
      kind: 'existing',
      user: linked,
      linked: false,
    });
    expect(resolveSsoUser(anIdp(), identity(), null, aUser())).toMatchObject({
      kind: 'existing',
      linked: true,
    });
    expect(resolveSsoUser(anIdp(), identity(), null, null)).toEqual({ kind: 'provision' });
    expect(resolveSsoUser(anIdp({ jitProvisioning: false }), identity(), null, null)).toEqual({
      kind: 'reject',
      reason: 'unknown_user',
    });
  });

  it('rechaza correos sin verificar, dominios ajenos, cuentas deshabilitadas y secuestros', () => {
    const reason = (...args: Parameters<typeof resolveSsoUser>) => {
      const r = resolveSsoUser(...args);
      return r.kind === 'reject' ? r.reason : r.kind;
    };
    expect(reason(anIdp(), identity({ emailVerified: false }), null, aUser())).toBe('email_not_verified');
    expect(reason(anIdp(), identity({ email: 'x@evil.test' }), null, null)).toBe('domain_not_allowed');
    expect(reason(anIdp(), identity(), aUser({ status: 'disabled' }), null)).toBe('user_disabled');
    expect(reason(anIdp(), identity(), null, aUser({ status: 'disabled' }))).toBe('user_disabled');
    // La cuenta ya pertenece a otra identidad del IdP: no se re-vincula por correo.
    expect(reason(anIdp(), identity(), null, aUser({ externalId: 'https://idp.test|otro' }))).toBe(
      'account_linked_elsewhere',
    );
  });

  it('valida la configuración', () => {
    expect(() => {
      assertValidIdentityProvider(anIdp());
    }).not.toThrow();
    for (const bad of [
      anIdp({ issuer: 'no-es-url' }),
      anIdp({ jwksUri: 'ftp://idp.test/jwks' }),
      anIdp({ scopes: ['email'] }),
      anIdp({ clientSecret: '' }),
      anIdp({ roleMappings: { g: ['Rol Inválido'] } }),
      anIdp({ roleMappings: { g: ['admin'] } }),
    ]) {
      expect(() => {
        assertValidIdentityProvider(bad);
      }).toThrow(ValidationError);
    }
  });
});
