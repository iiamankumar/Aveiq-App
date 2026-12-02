import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import { z } from 'zod';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { classifyCareerLevel, isDirectEmployerApplyUrl, isValidHttpsUrl } from './normalize.js';

const { Pool } = pg;
const root = path.dirname(fileURLToPath(import.meta.url));
const adminCookie = 'aveiq_admin';

const postSchema = z.object({
  title: z.string().trim().min(3).max(140),
  company: z.string().trim().min(2).max(140),
  companyUrl: z.string().url(),
  applyUrl: z.string().url(),
  workMode: z.enum(['Remote', 'Hybrid', 'On-site']),
  employmentType: z.enum(['Full-time', 'Internship', 'Part-time', 'Contract', 'Freelance']),
  location: z.string().trim().min(2).max(140),
  salary: z.string().max(100).optional().or(z.literal('')),
  description: z.string().trim().min(100).max(15000),
  contactEmail: z.string().email().max(254),
  category: z.string().max(80).optional().or(z.literal('')),
}).strict();

const reportSchema = z.object({
  reason: z.enum(['expired', 'misleading', 'duplicate', 'suspicious', 'wrong_apply_link', 'other']),
  details: z.string().trim().max(1000).optional().or(z.literal('')),
}).strict();

const careerLevels = new Set(['early-career', 'internship', 'fresher', 'early_career', 'experienced', 'unspecified']);
const workModes = new Set(['Remote', 'Hybrid', 'On-site']);
const employmentTypes = new Set(['Full-time', 'Internship', 'Part-time', 'Contract', 'Freelance']);

function safeEqual(left, right) {
  const leftHash = createHash('sha256').update(String(left)).digest();
  const rightHash = createHash('sha256').update(String(right)).digest();
  return timingSafeEqual(leftHash, rightHash);
}

function validId(value) {
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

function adminToken(expires, secret) {
  const signature = createHmac('sha256', secret).update(String(expires)).digest('hex');
  return `${expires}.${signature}`;
}

function setSessionCookie(res, token, env, maxAge) {
  const secure = env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${adminCookie}=${token}; HttpOnly; SameSite=Strict; Path=/api/admin; Max-Age=${maxAge}${secure}`);
}

function originAllowed(req, appOrigin) {
  const origin = req.get('origin');
  return !origin || origin === appOrigin;
}

function requireAdmin(req, res, next) {
  const token = String(req.headers.cookie || '')
    .split(';')
    .map(part => part.trim())
    .find(part => part.startsWith(`${adminCookie}=`))
    ?.slice(adminCookie.length + 1);
  const secret = req.app.locals.env.ADMIN_SECRET;
  if (!token || !secret) return res.sendStatus(401);
  const separator = token.indexOf('.');
  if (separator < 1) return res.sendStatus(401);
  const expires = token.slice(0, separator);
  const signature = token.slice(separator + 1);
  const expected = createHmac('sha256', secret).update(expires).digest('hex');
  if (!/^\d+$/.test(expires) || Number(expires) < Date.now() ||
      !/^[a-f\d]{64}$/i.test(signature) || !safeEqual(signature, expected)) {
    return res.sendStatus(401);
  }
  return next();
}

async function updateSubmissionStatus(pool, idValue, status) {
  const id = validId(idValue);
  if (!id) return { invalid: true };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const jobStatus = status === 'approved' ? 'published' : 'rejected';
    const { rows } = await client.query(
      "UPDATE jobs SET status=$1, updated_at=NOW() WHERE id=$2 AND status='pending' RETURNING id",
      [jobStatus, id],
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return { missing: true };
    }
    await client.query(
      'UPDATE employer_submissions SET review_status=$1, reviewed_at=NOW() WHERE job_id=$2',
      [status, id],
    );
    await client.query('COMMIT');
    return { id: rows[0].id };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client?.release();
  }
}

export function createApp({ pool, env = process.env } = {}) {
  const database = pool || new Pool({
    connectionString: env.DATABASE_URL,
    ssl: env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
  });
  const app = express();
  const appOrigin = env.APP_ORIGIN || env.RENDER_EXTERNAL_URL || 'http://localhost:3000';
  app.locals.env = env;
  app.locals.pool = database;

  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(cors({ origin: appOrigin, credentials: true }));
  app.use(express.json({ limit: '300kb' }));
  app.use('/api', rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));
  app.use(express.static(path.join(root, '../public')));

  app.post('/api/admin/session',
    rateLimit({ windowMs: 15 * 60_000, limit: 5, standardHeaders: true, legacyHeaders: false }),
    (req, res) => {
      const { ADMIN_SECRET } = env;
      if (!originAllowed(req, appOrigin)) return res.sendStatus(403);
      if (!ADMIN_SECRET || !safeEqual(req.body?.password || '', ADMIN_SECRET)) {
        return res.status(401).json({ error: 'Invalid admin password' });
      }
      const expires = Date.now() + 4 * 60 * 60_000;
      setSessionCookie(res, adminToken(expires, ADMIN_SECRET), env, 14400);
      return res.json({ ok: true, expiresAt: new Date(expires).toISOString() });
    });

  app.use('/api/admin', (req, res, next) => {
    if (req.path === '/ingest' || (req.path === '/session' && req.method === 'POST')) return next();
    if (!originAllowed(req, appOrigin)) return res.sendStatus(403);
    return requireAdmin(req, res, next);
  });

  app.delete('/api/admin/session', (req, res) => {
    setSessionCookie(res, '', env, 0);
    return res.json({ ok: true });
  });

  app.get('/api/health', async (_req, res) => {
    try {
      await database.query('SELECT 1');
      return res.json({ ok: true, service: 'aveiq-api' });
    } catch (error) {
      console.error('Health check failed:', error.message);
      return res.status(503).json({ ok: false, error: 'Database unavailable' });
    }
  });

  app.get('/api/jobs', async (req, res) => {
    const q = String(req.query.q || '').slice(0, 120);
    const location = String(req.query.location || '').slice(0, 100);
    const mode = String(req.query.mode || '');
    const type = String(req.query.type || '');
    const career = String(req.query.career || '');
    const companyType = String(req.query.companyType || '');
    if ((mode && !workModes.has(mode)) || (type && !employmentTypes.has(type)) ||
        (career && !careerLevels.has(career))) {
      return res.status(400).json({ error: 'Invalid listing filter' });
    }

    const values = [];
    let sql = `SELECT id,title,company_name,company_url,apply_url,location,work_mode,employment_type,
      category,salary,description,career_level,company_type,source_name,source_url,published_at,
      first_seen_at,last_seen_at,created_at,is_verified FROM jobs
      WHERE status='published' AND (expires_at IS NULL OR expires_at>NOW())`;
    if (q) {
      values.push(`%${q}%`);
      sql += ` AND (title ILIKE $${values.length} OR company_name ILIKE $${values.length}
        OR description ILIKE $${values.length} OR category ILIKE $${values.length})`;
    }
    if (location) {
      values.push(`%${location}%`);
      sql += ` AND location ILIKE $${values.length}`;
    }
    if (mode) {
      values.push(mode);
      sql += ` AND work_mode=$${values.length}`;
    }
    if (type) {
      values.push(type);
      sql += ` AND employment_type=$${values.length}`;
    }
    if (career) {
      if (career === 'early-career') {
        values.push(['internship', 'fresher', 'early_career']);
        sql += ` AND career_level=ANY($${values.length}::text[])`;
      } else {
        values.push(career);
        sql += ` AND career_level=$${values.length}`;
      }
    }
    if (companyType) {
      values.push(companyType);
      sql += ` AND company_type=$${values.length}`;
    }
    sql += ' ORDER BY published_at DESC NULLS LAST, created_at DESC LIMIT 300';
    try {
      const [{ rows }, sync] = await Promise.all([
        database.query(sql, values),
        database.query("SELECT MAX(completed_at) AS last_success FROM source_syncs WHERE status='success'"),
      ]);
      return res.json({
        jobs: rows,
        updatedAt: new Date().toISOString(),
        lastSuccessfulSync: sync.rows[0]?.last_success || null,
      });
    } catch (error) {
      console.error('Listing query failed:', error.message);
      return res.status(500).json({ error: 'Could not retrieve listings' });
    }
  });

  app.get('/api/jobs/:id', async (req, res) => {
    const id = validId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid listing ID' });
    try {
      const { rows } = await database.query(
        "SELECT * FROM jobs WHERE id=$1 AND status='published' AND (expires_at IS NULL OR expires_at>NOW())",
        [id],
      );
      if (!rows[0]) return res.status(404).json({ error: 'Listing not found or no longer active' });
      return res.json({ job: rows[0] });
    } catch (error) {
      console.error('Listing detail query failed:', error.message);
      return res.status(500).json({ error: 'Could not retrieve listing' });
    }
  });

  app.post('/api/jobs/:id/report',
    rateLimit({ windowMs: 60 * 60_000, limit: 5, standardHeaders: true, legacyHeaders: false }),
    async (req, res) => {
      const parsed = reportSchema.safeParse(req.body);
      if (!parsed.success) return res.status(400).json({ error: 'Choose a valid report reason' });
      const id = validId(req.params.id);
      if (!id) return res.status(400).json({ error: 'Invalid listing ID' });
      try {
        const job = await database.query(
          "SELECT id FROM jobs WHERE id=$1 AND status='published' AND (expires_at IS NULL OR expires_at>NOW())",
          [id],
        );
        if (!job.rows[0]) return res.status(404).json({ error: 'Listing is no longer available' });
        await database.query(
          'INSERT INTO listing_reports(job_id,reason,details) VALUES($1,$2,$3)',
          [id, parsed.data.reason, parsed.data.details || null],
        );
        return res.status(202).json({ ok: true, message: 'Report received for review' });
      } catch (error) {
        console.error('Could not save listing report:', error.message);
        return res.status(500).json({ error: 'Report could not be saved' });
      }
    });

  app.post('/api/employer/jobs',
    rateLimit({ windowMs: 60 * 60_000, limit: 5, standardHeaders: true, legacyHeaders: false }),
    async (req, res) => {
      const parsed = postSchema.safeParse(req.body);
      if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid submission' });
      const value = parsed.data;
      if (!isValidHttpsUrl(value.companyUrl) || !isValidHttpsUrl(value.applyUrl)) {
        return res.status(400).json({ error: 'Use secure HTTPS company and application links' });
      }
      if (!isDirectEmployerApplyUrl(value.applyUrl, value.companyUrl)) {
        return res.status(400).json({ error: 'Application link must be on the company website or a recognised applicant-tracking system' });
      }

      let client;
      try {
        client = await database.connect();
        await client.query('BEGIN');
        const { rows } = await client.query(`
          INSERT INTO jobs (
            external_id,source_key,source_name,source_url,title,company_name,company_url,
            apply_url,location,work_mode,employment_type,category,salary,description,
            career_level,company_type,is_verified,status
          ) VALUES($1,'employer_submission','Employer submission',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'Employer',FALSE,'pending')
          RETURNING id
        `, [
          `submission-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          value.companyUrl, value.title, value.company, value.companyUrl, value.applyUrl,
          value.location, value.workMode, value.employmentType, value.category || null,
          value.salary || null, value.description,
          classifyCareerLevel(value.title, value.description, value.employmentType),
        ]);
        await client.query(
          'INSERT INTO employer_submissions(job_id,contact_email) VALUES($1,$2)',
          [rows[0].id, value.contactEmail],
        );
        await client.query('COMMIT');
        return res.status(202).json({ ok: true, id: rows[0].id, message: 'Submitted for manual review' });
      } catch (error) {
        if (client) {
          try {
            await client.query('ROLLBACK');
          } catch (rollbackError) {
            console.error('Could not roll back employer submission:', rollbackError.message);
          }
        }
        console.error('Could not save employer submission:', error.message);
        return res.status(500).json({ error: 'Submission could not be saved' });
      } finally {
        client?.release();
      }
    });

  app.get('/api/admin/submissions', async (_req, res) => {
    try {
      const { rows } = await database.query(`
        SELECT j.id,j.title,j.company_name,j.company_url,j.apply_url,j.location,j.employment_type,
          j.created_at,s.contact_email,j.description,j.work_mode,j.salary,j.category
        FROM jobs j JOIN employer_submissions s ON s.job_id=j.id
        WHERE j.status='pending' AND s.review_status='pending'
        ORDER BY j.created_at ASC LIMIT 200
      `);
      return res.json({ submissions: rows });
    } catch (error) {
      console.error('Could not load employer submissions:', error.message);
      return res.status(500).json({ error: 'Could not load submissions' });
    }
  });

  app.post('/api/admin/jobs/:id/approve', async (req, res) => {
    try {
      const result = await updateSubmissionStatus(database, req.params.id, 'approved');
      if (result.invalid) return res.status(400).json({ error: 'Invalid listing ID' });
      if (result.missing) return res.status(404).json({ error: 'Pending listing not found' });
      return res.json({ ok: true, id: result.id });
    } catch (error) {
      console.error('Could not approve employer submission:', error.message);
      return res.status(500).json({ error: 'Could not approve listing' });
    }
  });

  app.post('/api/admin/jobs/:id/reject', async (req, res) => {
    try {
      const result = await updateSubmissionStatus(database, req.params.id, 'rejected');
      if (result.invalid) return res.status(400).json({ error: 'Invalid listing ID' });
      if (result.missing) return res.status(404).json({ error: 'Pending listing not found' });
      return res.json({ ok: true, id: result.id });
    } catch (error) {
      console.error('Could not reject employer submission:', error.message);
      return res.status(500).json({ error: 'Could not reject listing' });
    }
  });

  app.post('/api/admin/jobs/:id/expire', async (req, res) => {
    const id = validId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid listing ID' });
    try {
      const { rows } = await database.query(
        "UPDATE jobs SET status='expired',updated_at=NOW() WHERE id=$1 AND status='published' RETURNING id",
        [id],
      );
      if (!rows[0]) return res.status(404).json({ error: 'Published listing not found' });
      return res.json({ ok: true, id: rows[0].id });
    } catch (error) {
      console.error('Could not expire listing:', error.message);
      return res.status(500).json({ error: 'Could not remove listing' });
    }
  });

  app.get('/api/admin/reports', async (_req, res) => {
    try {
      const { rows } = await database.query(`
        SELECT r.id,r.reason,r.details,r.status,r.created_at,j.id AS job_id,j.title,
          j.company_name,j.source_url,j.apply_url
        FROM listing_reports r JOIN jobs j ON j.id=r.job_id
        WHERE r.status='open' ORDER BY r.created_at ASC LIMIT 300
      `);
      return res.json({ reports: rows });
    } catch (error) {
      console.error('Could not load listing reports:', error.message);
      return res.status(500).json({ error: 'Could not load reports' });
    }
  });

  app.post('/api/admin/reports/:id/:action', async (req, res) => {
    const id = validId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid report ID' });
    const status = req.params.action === 'resolve' ? 'resolved' :
      req.params.action === 'dismiss' ? 'dismissed' : null;
    if (!status) return res.status(400).json({ error: 'Invalid report action' });
    try {
      const { rows } = await database.query(
        "UPDATE listing_reports SET status=$1,reviewed_at=NOW() WHERE id=$2 AND status='open' RETURNING id",
        [status, id],
      );
      if (!rows[0]) return res.status(404).json({ error: 'Open report not found' });
      return res.json({ ok: true, id: rows[0].id, status });
    } catch (error) {
      console.error('Could not update listing report:', error.message);
      return res.status(500).json({ error: 'Could not update report' });
    }
  });

  app.post('/api/admin/ingest', async (req, res) => {
    if (!env.INGEST_SECRET || !safeEqual(req.get('x-ingest-secret') || '', env.INGEST_SECRET)) {
      return res.sendStatus(401);
    }
    try {
      const { spawn } = await import('node:child_process');
      const child = spawn(process.execPath, [path.join(root, 'ingest.js')], {
        env,
        stdio: 'ignore',
        detached: true,
      });
      child.once('error', error => console.error('Could not start ingestion process:', error.message));
      child.unref();
      return res.status(202).json({ ok: true, message: 'Ingestion started' });
    } catch (error) {
      console.error('Could not start ingestion:', error.message);
      return res.status(500).json({ error: 'Could not start ingestion' });
    }
  });

  app.get('/admin', (_req, res) => res.sendFile(path.join(root, '../public/admin.html')));
  app.get('*', (_req, res) => res.sendFile(path.join(root, '../public/index.html')));
  app.use((error, _req, res, _next) => {
    if (error.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON request body' });
    if (error.type === 'entity.too.large') return res.status(413).json({ error: 'Request body is too large' });
    console.error('Unhandled request error:', error.message);
    return res.status(500).json({ error: 'Unexpected server error' });
  });
  return app;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const app = createApp();
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => console.log(`Aveiq listening on port ${port}`));
}
