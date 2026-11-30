import { createServer, type Server } from 'node:http';
import { type AddressInfo } from 'node:net';
import { exportJWK, generateKeyPair, SignJWT, UnsecuredJWT, type CryptoKey, type JWK } from 'jose';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { AuthenticationError, UpstreamError } from '../../../src/domain/shared/errors.js';
import { HttpOidcClient } from '../../../src/infrastructure/oidc/http-oidc-client.js';
import { anIdp } from '../../support/fixtures.js';

describe('HttpOidcClient', () => {
  let server: Server;
  let base: string;
  let privateKey: CryptoKey;
  let otherKey: CryptoKey;
  const client = new HttpOidcClient();

  beforeAll(async () => {
    const pair = await generateKeyPair('ES256');
    privateKey = pair.privateKey;
    otherKey = (await generateKeyPair('ES256')).privateKey;
    const jwk: JWK = { ...(await exportJWK(pair.publicKey)), kid: 'k1', alg: 'ES256' };
    server = createServer((_req, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => {
    server.close();
  });

  const idp = () => anIdp({ jwksUri: `${base}/jwks`, groupsClaim: 'roles' });
  const token = (claims: Record<string, unknown> = {}, key = privateKey, aud = 'gw') =>
    new SignJWT({ email: 'ana@acme.test', email_verified: true, nonce: 'n1', roles: 'hr', ...claims })
      .setProtectedHeader({ alg: 'ES256', kid: 'k1' })
      .setIssuer('https://idp.test')
      .setAudience(aud)
      .setSubject('sub-1')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(key);

  it('extrae la identidad (grupos como string o arreglo, email_verified estricto)', async () => {
    expect(await client.verifyIdToken(idp(), await token({ name: 'Ana' }), 'n1')).toEqual({
      issuer: 'https://idp.test',
      subject: 'sub-1',
      email: 'ana@acme.test',
      emailVerified: true,
      name: 'Ana',
      groups: ['hr'],
    });
    const loose = await client.verifyIdToken(
      idp(),
      await token({ email_verified: 'true', roles: undefined }),
      'n1',
    );
    expect(loose).toMatchObject({ emailVerified: false, groups: [] });
  });

  it('rechaza nonce distinto, audiencia ajena, firma de otra clave, sin email y alg none', async () => {
    const reject = async (jwt: string, nonce = 'n1') =>
      expect(client.verifyIdToken(idp(), jwt, nonce)).rejects.toBeInstanceOf(AuthenticationError);
    await reject(await token(), 'otro');
    await reject(await token({}, privateKey, 'otra-app'));
    await reject(await token({}, otherKey));
    await reject(await token({ email: undefined }));
    await reject(
      new UnsecuredJWT({ email: 'ana@acme.test', nonce: 'n1' })
        .setIssuer('https://idp.test')
        .setAudience('gw')
        .setSubject('sub-1')
        .setIssuedAt()
        .setExpirationTime('5m')
        .encode(),
    );
  });

  it('canjea el código con Basic + PKCE y traduce errores del IdP', async () => {
    const fetchFn = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ id_token: 'abc' }))
      .mockResolvedValueOnce(Response.json({ error: 'invalid_grant' }, { status: 400 }))
      .mockResolvedValueOnce(Response.json({ access_token: 'x' }))
      .mockRejectedValueOnce(new TypeError('fetch failed'));
    const oidc = new HttpOidcClient({ fetchFn });
    const input = { code: 'c', redirectUri: 'https://gw/sso/callback', codeVerifier: 'v' };

    expect(await oidc.exchangeCode(anIdp(), input)).toBe('abc');
    const [, init] = fetchFn.mock.calls[0] as [string, RequestInit];
    expect(init.headers).toMatchObject({ authorization: `Basic ${Buffer.from('gw:s').toString('base64')}` });
    expect((init.body as URLSearchParams).get('code_verifier')).toBe('v');

    await expect(oidc.exchangeCode(anIdp(), input)).rejects.toThrow(/invalid_grant/);
    await expect(oidc.exchangeCode(anIdp(), input)).rejects.toThrow(/id_token/);
    await expect(oidc.exchangeCode(anIdp(), input)).rejects.toBeInstanceOf(UpstreamError);
  });

  it('descubre endpoints y exige los campos obligatorios', async () => {
    const doc = {
      issuer: 'https://idp.test',
      authorization_endpoint: 'a',
      token_endpoint: 't',
      jwks_uri: 'j',
    };
    const fetchFn = vi
      .fn()
      .mockResolvedValueOnce(Response.json(doc))
      .mockResolvedValueOnce(Response.json({ issuer: 'x' }))
      .mockResolvedValueOnce(new Response(null, { status: 404 }));
    const oidc = new HttpOidcClient({ fetchFn });
    expect(await oidc.discover('https://idp.test/')).toEqual({
      issuer: 'https://idp.test',
      authorizationEndpoint: 'a',
      tokenEndpoint: 't',
      jwksUri: 'j',
    });
    expect(fetchFn.mock.calls[0]?.[0]).toBe('https://idp.test/.well-known/openid-configuration');
    await expect(oidc.discover('https://idp.test')).rejects.toThrow(/authorization_endpoint/);
    await expect(oidc.discover('https://idp.test')).rejects.toThrow(/404/);
  });
});
