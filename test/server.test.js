import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createApp } from '../src/server.js';

function fakePool(overrides = {}) {
  const calls = [];
  const pool = {
    calls,
    async query(sql, values = []) {
      calls.push({ sql, values });
      if (overrides.query) {
        const result = await overrides.query(sql, values);
        if (result) return result;
      }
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
          if (overrides.connectQuery) {
            const result = await overrides.connectQuery(sql, values);
            if (result) return result;
          }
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
    const html = await home.text();
    assert.match(html, /Your first opportunity/);
    assert.match(html, /Verified internships &amp; fresher jobs at Indian startups/);
    assert.match(html, /id="company-filter"[^>]*>[\s\S]*?<option>Startup<\/option>/);
    assert.match(html, /id="signup-form"/);
    assert.match(html, /id="ats-form"/);
    assert.match(html, /Engineers/);
    assert.doesNotMatch(html, /href="\/admin"/);
    const admin = await fetch(`${baseUrl}/admin`);
    assert.equal(admin.status, 200);
    assert.match(await admin.text(), /Admin sign in/);
  });
});

test('candidate signup hashes passwords and creates an HTTP-only session', async () => {
  let savedPasswordHash;
  const pool = fakePool({
    connectQuery(sql, values) {
      if (sql.includes('INSERT INTO candidate_accounts')) {
        savedPasswordHash = values[1];
        return { rows: [{ id: 19, email: values[0] }] };
      }
      return { rows: [] };
    },
    query(sql) {
      if (sql.includes('FROM candidate_sessions')) {
        return { rows: [{ id: 19, email: 'person@example.in', full_name: '', location: '', desired_role: '', skills: [], resume_text: '' }] };
      }
      if (sql.includes('SELECT a.id,a.email,a.password_hash')) {
        return { rows: [{ id: 19, email: 'person@example.in', full_name: '', password_hash: savedPasswordHash }] };
      }
      return { rows: [] };
    },
  });
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000', NODE_ENV: 'production' } });
  await withServer(app, async baseUrl => {
    const response = await fetch(`${baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'Person@Example.in', password: 'a-long-safe-password-123' }),
    });
    assert.equal(response.status, 201);
    assert.deepEqual((await response.json()).user, { id: 19, email: 'person@example.in', fullName: '' });
    const cookieHeader = response.headers.get('set-cookie');
    assert.match(cookieHeader, /^aveiq_candidate=[\w-]+; HttpOnly; SameSite=Strict; Path=\/api;/);
    assert.match(cookieHeader, /; Secure$/);
    assert.match(savedPasswordHash, /^scrypt\$[a-f\d]{32}\$[a-f\d]{128}$/);
    assert.notEqual(savedPasswordHash, 'a-long-safe-password-123');
    assert.ok(pool.calls.some(call => call.sql.includes('INSERT INTO candidate_sessions')));
    const login = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'person@example.in', password: 'a-long-safe-password-123' }),
    });
    assert.equal(login.status, 200);
    assert.match(login.headers.get('set-cookie'), /^aveiq_candidate=/);
  });
});

test('profile is private and login origin is checked', async () => {
  const pool = fakePool({
    query(sql) {
      if (sql.includes('FROM candidate_sessions')) {
        return { rows: [{ id: 19, email: 'person@example.in', full_name: 'Candidate', location: 'Pune', desired_role: 'Engineer Intern', skills: ['JS'], resume_text: 'private resume' }] };
      }
      return { rows: [] };
    },
  });
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const anonymous = await fetch(`${baseUrl}/api/profile`);
    assert.equal(anonymous.status, 401);
    const crossOrigin = await fetch(`${baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://attacker.example' },
      body: JSON.stringify({ email: 'person@example.in', password: 'a-long-safe-password-123' }),
    });
    assert.equal(crossOrigin.status, 403);
    const profile = await fetch(`${baseUrl}/api/profile`, { headers: { cookie: 'aveiq_candidate=opaque-session' } });
    assert.equal(profile.status, 200);
    assert.deepEqual((await profile.json()).profile, {
      id: 19, email: 'person@example.in', fullName: 'Candidate',
      location: 'Pune', desiredRole: 'Engineer Intern', skills: ['JS'], resumeText: 'private resume',
    });
  });
});

test('ATS role score requires a session and compares the stored resume with a live job', async () => {
  const pool = fakePool({
    query(sql) {
      if (sql.includes('FROM candidate_sessions')) {
        return { rows: [{ id: 19, email: 'person@example.in', full_name: 'Candidate', resume_text: 'SUMMARY frontend developer React JavaScript. '.repeat(30) }] };
      }
      if (sql.includes('SELECT title,category,description FROM jobs')) {
        return { rows: [{ title: 'Frontend Engineer Intern', category: 'Engineering', description: 'Build React interfaces with JavaScript.' }] };
      }
      return { rows: [] };
    },
  });
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const anonymous = await fetch(`${baseUrl}/api/profile/ats-score`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jobId: 7 }),
    });
    assert.equal(anonymous.status, 401);
    const response = await fetch(`${baseUrl}/api/profile/ats-score`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: 'aveiq_candidate=opaque-session' },
      body: JSON.stringify({ jobId: 7 }),
    });
    assert.equal(response.status, 200);
    const { result } = await response.json();
    assert.equal(Number.isInteger(result.score), true);
    assert.ok(result.breakdown.roleKeywords.matched.includes('react'));
    assert.match(result.disclaimer, /not an employer ATS result/);
  });
});

test('candidate can save a published job to their account', async () => {
  const pool = fakePool({
    query(sql) {
      if (sql.includes('FROM candidate_sessions')) {
        return { rows: [{ id: 19, email: 'person@example.in', full_name: 'Candidate', resume_text: '' }] };
      }
      if (sql.includes('INSERT INTO candidate_saved_jobs')) return { rows: [{ job_id: 42 }] };
      return { rows: [] };
    },
  });
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const anonymous = await fetch(`${baseUrl}/api/jobs/42/save`, { method: 'POST' });
    assert.equal(anonymous.status, 401);
    const response = await fetch(`${baseUrl}/api/jobs/42/save`, {
      method: 'POST', headers: { cookie: 'aveiq_candidate=opaque-session' },
    });
    assert.equal(response.status, 201);
    assert.deepEqual(await response.json(), { ok: true, saved: true, jobId: 42 });
  });
});

test('verified company source directory lists the official careers board and actual active count', async () => {
  const pool = fakePool({
    query(sql) {
      if (sql.includes('GROUP BY company_name')) return { rows: [{ company_name: 'Atlys', active_jobs: 3 }] };
      return { rows: [] };
    },
  });
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const response = await fetch(`${baseUrl}/api/companies`);
    const data = await response.json();
    assert.equal(response.status, 200);
    const atlys = data.companies.find(company => company.name === 'Atlys');
    assert.equal(atlys.activeJobs, 3);
    assert.equal(atlys.sourceType, 'Ashby');
    assert.equal(atlys.careersUrl, 'https://careers.atlys.com/');
    assert.equal(data.companies.length, 11);
  });
});

test('contact form persists a categorized message for private review', async () => {
  const pool = fakePool();
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const response = await fetch(`${baseUrl}/api/contact`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'A Candidate', email: 'HELP@EXAMPLE.IN', category: 'support', message: 'Please help me report an expired listing.' }),
    });
    assert.equal(response.status, 202);
    const insert = pool.calls.find(call => call.sql.includes('INSERT INTO contact_messages'));
    assert.deepEqual(insert.values, ['A Candidate', 'help@example.in', 'support', 'Please help me report an expired listing.']);
  });
});

test('candidate can permanently delete their profile and saved data after password confirmation', async () => {
  let savedPasswordHash;
  const pool = fakePool({
    connectQuery(sql, values) {
      if (sql.includes('INSERT INTO candidate_accounts')) {
        savedPasswordHash = values[1];
        return { rows: [{ id: 19, email: values[0] }] };
      }
      return { rows: [] };
    },
    query(sql) {
      if (sql.includes('FROM candidate_sessions')) {
        return { rows: [{ id: 19, email: 'person@example.in', full_name: 'Candidate', resume_text: '' }] };
      }
      if (sql.includes('SELECT password_hash FROM candidate_accounts')) return { rows: [{ password_hash: savedPasswordHash }] };
      return { rows: [] };
    },
  });
  const app = createApp({ pool, env: { APP_ORIGIN: 'http://localhost:3000' } });
  await withServer(app, async baseUrl => {
    const signup = await fetch(`${baseUrl}/api/auth/signup`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'person@example.in', password: 'a-long-safe-password-123' }),
    });
    const cookie = signup.headers.get('set-cookie').split(';', 1)[0];
    const response = await fetch(`${baseUrl}/api/auth/account`, {
      method: 'DELETE', headers: { 'content-type': 'application/json', cookie },
      body: JSON.stringify({ password: 'a-long-safe-password-123' }),
    });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('set-cookie'), /Max-Age=0/);
    assert.ok(pool.calls.some(call => call.sql === 'DELETE FROM candidate_accounts WHERE id=$1'));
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
    assert.match(listingQuery.sql, /CASE WHEN company_type='Startup' THEN 0 ELSE 1 END/);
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
