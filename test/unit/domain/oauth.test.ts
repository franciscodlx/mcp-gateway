import { describe, expect, it } from 'vitest';
import {
  computeS256Challenge,
  isValidCodeChallenge,
  verifyPkceS256,
} from '../../../src/domain/oauth/pkce.js';
import { isRedirectUriAllowed, isRegistrableRedirectUri } from '../../../src/domain/oauth/redirect-uri.js';

describe('PKCE S256', () => {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

  it('coincide con el vector de prueba de RFC 7636', () => {
    expect(computeS256Challenge(verifier)).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('acepta el verifier correcto y rechaza otro', () => {
    const challenge = computeS256Challenge(verifier);
    expect(isValidCodeChallenge(challenge)).toBe(true);
    expect(verifyPkceS256(verifier, challenge)).toBe(true);
    expect(verifyPkceS256(`${verifier.slice(0, -1)}x`, challenge)).toBe(false);
  });

  it('rechaza verifiers fuera de especificación (demasiado cortos)', () => {
    expect(verifyPkceS256('corto', computeS256Challenge('corto'))).toBe(false);
  });
});

describe('redirect_uri', () => {
  it.each([
    ['https://app.example.com/cb', true],
    ['http://127.0.0.1:3000/cb', true],
    ['http://localhost/cb', true],
    ['cursor://oauth/callback', true],
    ['http://evil.example.com/cb', false],
    ['https://app.example.com/cb#frag', false],
    ['javascript:alert(1)', false],
    ['no es una url', false],
  ])('registrable(%s) → %s', (uri, expected) => {
    expect(isRegistrableRedirectUri(uri)).toBe(expected);
  });

  it('exige coincidencia exacta salvo el puerto en loopback', () => {
    const registered = ['https://app.example.com/cb', 'http://127.0.0.1/callback'];
    expect(isRedirectUriAllowed(registered, 'https://app.example.com/cb')).toBe(true);
    expect(isRedirectUriAllowed(registered, 'https://app.example.com/cb/extra')).toBe(false);
    expect(isRedirectUriAllowed(registered, 'https://app.example.com/cb?x=1')).toBe(false);
    expect(isRedirectUriAllowed(registered, 'http://127.0.0.1:51234/callback')).toBe(true);
    expect(isRedirectUriAllowed(registered, 'http://127.0.0.1:51234/otro')).toBe(false);
    expect(isRedirectUriAllowed(registered, 'http://localhost:51234/callback')).toBe(false);
  });
});
