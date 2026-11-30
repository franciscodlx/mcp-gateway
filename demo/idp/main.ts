import { createDemoIdpApp } from './app.js';

const port = Number(process.env['PORT'] ?? 7402);
const issuer = (process.env['IDP_ISSUER'] ?? `http://localhost:${port}`).replace(/\/+$/, '');

const app = await createDemoIdpApp({
  issuer,
  clientId: process.env['IDP_CLIENT_ID'] ?? 'mcp-gateway',
  clientSecret: process.env['IDP_CLIENT_SECRET'] ?? 'demo-idp-secret-change-me',
  redirectUris: (process.env['IDP_REDIRECT_URIS'] ?? 'http://localhost:7400/sso/callback').split(','),
});
app.listen(port, '0.0.0.0', () => {
  console.log(`IdP OIDC demo en ${issuer} (puerto ${port})`);
});
