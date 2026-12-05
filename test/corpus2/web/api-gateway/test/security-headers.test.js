const request = require('supertest');
const { createApp } = require('../src/app');

describe('security headers and transport', () => {
  let app;

  beforeAll(() => {
    app = createApp({ trustProxy: true, rateLimit: false });
  });

  it('redirects plain http to https so TLS is always used', async () => {
    const res = await request(app).get('/v1/health').set('X-Forwarded-Proto', 'http');
    expect(res.status).toBe(301);
    expect(res.headers.location).toMatch(/^https:\/\//);
  });

  it('sends HSTS with a one-year max-age', async () => {
    const res = await request(app).get('/v1/health').set('X-Forwarded-Proto', 'https');
    expect(res.headers['strict-transport-security']).toBe('max-age=31536000; includeSubDomains');
  });

  it('sets nosniff and refuses to be framed', async () => {
    const res = await request(app).get('/v1/health').set('X-Forwarded-Proto', 'https');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
  });

  it('does not leak bcrypt or argon2 details in login errors', async () => {
    const res = await request(app)
      .post('/v1/login')
      .set('X-Forwarded-Proto', 'https')
      .send({ email: 'nobody@example.test', password: 'definitely-wrong' });
    expect(res.status).toBe(401);
    expect(JSON.stringify(res.body)).not.toMatch(/bcrypt|argon2|\$2[aby]\$/i);
  });

  it('answers 401 when no RS256 bearer token is sent', async () => {
    const res = await request(app).get('/v1/orders').set('X-Forwarded-Proto', 'https');
    expect(res.status).toBe(401);
    expect(res.headers['www-authenticate']).toMatch(/^Bearer/);
  });

  it('answers 401 for a bearer value that is not a JWT at all', async () => {
    const res = await request(app)
      .get('/v1/orders')
      .set('X-Forwarded-Proto', 'https')
      .set('Authorization', 'Bearer not-a-token');
    expect(res.status).toBe(401);
  });
});
