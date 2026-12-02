import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createApp } from '../src/server.js';

function fakePool() {
  const calls = [];
  const pool = {
    calls,
    async query(sql, values = []) {
      calls.push({ sql, values });
      if (sql.includes('MAX(completed_at)')) return { rows: [{ last_success: null }] };
      if (sql.includes('FROM jobs') && sql.includes('SELECT id,title')) return { rows: [] };
      if (sql.includes('FROM jobs') && sql.includes('SELECT id FROM')) return { rows: [{ id: 8 }] };
      if (sql.includes('FROM jobs') && sql.includes('SELECT *')) return { rows: [] };
      if (sql.includes('UPDATE jobs') && sql.includes('RETURNING id')) return { rows: [{ id: 8 }] };
      return { rows: [] };
    },
    async connect() {
      return {
        async query(sql, values = []) {
          calls.push({ sql, values });
          if (sql.includes('INSERT INTO jobs')) return { rows: [{ id: 41 }] };
          return { rows: [] };
        },
        release() {},
      };
    },
  };
  return pool;
}

async function withServer(app, run) {
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    await run(`http://127.0.0.1:${port}`);
  } finally {
    server.close();
    await once(server, 'close');
  }
}

test('candidate and admin pages are served by the app', async () => {
  const app = createApp({ pool: fakePool(), env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const home = await fetch(baseUrl);
    assert.equal(home.status, 200);
    assert.match(await home.text(), /Your first opportunity/);
    const admin = await fetch(`${baseUrl}/admin`);
    assert.equal(admin.status, 200);
    assert.match(await admin.text(), /Admin sign in/);
  });
});

test('admin login issues a session cookie and protects review endpoints', async () => {
  const pool = fakePool();
  const app = createApp({
    pool,
    env: { ADMIN_SECRET: 'test-secret-with-more-than-32-characters', RENDER_EXTERNAL_URL: 'https://aveiq.onrender.com' },
  });
  await withServer(app, async baseUrl => {
    const denied = await fetch(`${baseUrl}/api/admin/submissions`);
    assert.equal(denied.status, 401);

    const crossOrigin = await fetch(`${baseUrl}/api/admin/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://attacker.example' },
      body: JSON.stringify({ password: 'test-secret-with-more-than-32-characters' }),
    });
    assert.equal(crossOrigin.status, 403);

    const login = await fetch(`${baseUrl}/api/admin/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://aveiq.onrender.com' },
      body: JSON.stringify({ password: 'test-secret-with-more-than-32-characters' }),
    });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie').split(';', 1)[0];
    assert.match(cookie, /^aveiq_admin=\d+\.[a-f\d]{64}$/);

    const queue = await fetch(`${baseUrl}/api/admin/submissions`, { headers: { cookie } });
    assert.equal(queue.status, 200);
    assert.deepEqual(await queue.json(), { submissions: [] });
  });
});

test('listing filters validate enums and query values remain parameterized', async () => {
  const pool = fakePool();
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const invalid = await fetch(`${baseUrl}/api/jobs?career=all`);
    assert.equal(invalid.status, 400);

    const response = await fetch(`${baseUrl}/api/jobs?q=${encodeURIComponent("dev' OR TRUE --")}`);
    assert.equal(response.status, 200);
    assert.deepEqual((await response.json()).jobs, []);
    const listingQuery = pool.calls.find(call => call.sql.includes('SELECT id,title'));
    assert.deepEqual(listingQuery.values, ["%dev' OR TRUE --%"]);
    assert.match(listingQuery.sql, /ILIKE \$1/);
  });
});

test('the early-career feed is filtered in SQL before applying the listing limit', async () => {
  const pool = fakePool();
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const response = await fetch(`${baseUrl}/api/jobs?career=early-career`);
    assert.equal(response.status, 200);
    const listingQuery = pool.calls.find(call => call.sql.includes('SELECT id,title'));
    assert.deepEqual(listingQuery.values, [['internship', 'fresher', 'early_career']]);
    assert.match(listingQuery.sql, /career_level=ANY\(\$1::text\[\]\)/);
  });
});

test('employer submissions reject aggregator application links before writing', async () => {
  const pool = fakePool();
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const response = await fetch(`${baseUrl}/api/employer/jobs`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        title: 'Software Engineer Intern',
        company: 'Example Company',
        companyUrl: 'https://example.in',
        applyUrl: 'https://jobs-aggregator.example/role',
        workMode: 'Remote',
        employmentType: 'Internship',
        location: 'India',
        description: 'A complete role description with responsibilities, requirements and eligibility details. '.repeat(2),
        contactEmail: 'hiring@example.in',
      }),
    });
    assert.equal(response.status, 400);
    assert.equal(pool.calls.length, 0);
  });
});

test('valid employer submissions are inserted pending inside a transaction', async () => {
  const pool = fakePool();
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const response = await fetch(`${baseUrl}/api/employer/jobs`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        title: 'Software Engineer Intern',
        company: 'Example Company',
        companyUrl: 'https://example.in',
        applyUrl: 'https://careers.example.in/jobs/intern',
        workMode: 'Remote',
        employmentType: 'Internship',
        location: 'India',
        description: 'A complete role description with responsibilities, requirements and eligibility details. '.repeat(2),
        contactEmail: 'hiring@example.in',
      }),
    });
    assert.equal(response.status, 202);
    assert.equal((await response.json()).id, 41);
    assert.ok(pool.calls.some(call => call.sql === 'BEGIN'));
    assert.ok(pool.calls.some(call => call.sql.includes(",'Employer',FALSE,'pending')")));
    assert.ok(pool.calls.some(call => call.sql === 'COMMIT'));
  });
});
