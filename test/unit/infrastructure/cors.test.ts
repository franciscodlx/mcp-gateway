import express from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { apiCors } from '../../../src/presentation/http/middleware/cors.js';

const app = (origins: string[]) =>
  express()
    .use(apiCors(origins))
    .get('/x', (_req, res) => {
      res.json({ ok: true });
    });

describe('apiCors con lista explícita', () => {
  it('refleja solo orígenes permitidos', async () => {
    const allowed = await request(app(['https://app.test']))
      .get('/x')
      .set('origin', 'https://app.test');
    expect(allowed.headers['access-control-allow-origin']).toBe('https://app.test');
    expect(allowed.headers['vary']).toContain('Origin');

    const other = await request(app(['https://app.test']))
      .get('/x')
      .set('origin', 'https://evil.test');
    expect(other.headers['access-control-allow-origin']).toBeUndefined();
    const preflight = await request(app(['https://app.test']))
      .options('/x')
      .set('origin', 'https://evil.test')
      .set('access-control-request-method', 'POST');
    expect(preflight.status).toBe(204);
    expect(preflight.headers['access-control-allow-methods']).toBeUndefined();
  });
});
