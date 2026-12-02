import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import { z } from 'zod';
import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { createHash, createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { scoreResume } from './ats.js';
import { classifyCareerLevel, isDirectEmployerApplyUrl, isValidHttpsUrl } from './normalize.js';

const { Pool } = pg;
const root = path.dirname(fileURLToPath(import.meta.url));
const adminCookie = 'aveiq_admin';
const candidateCookie = 'aveiq_candidate';
const scrypt = promisify(scryptCallback);
const sourceRegistry = JSON.parse(await readFile(path.join(root, '../data/verified-company-sources.json'), 'utf8'));
const sessionLifetimeMs = 30 * 24 * 60 * 60 * 1000;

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
const credentialsSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(12).max(128),
}).strict();
const profileSchema = z.object({
  fullName: z.string().trim().max(120),
  location: z.string().trim().max(120),
  desiredRole: z.string().trim().max(140),
  skills: z.array(z.string().trim().min(1).max(40)).max(30),
  resumeText: z.string().max(30000),
}).strict();
const atsScoreSchema = z.object({
  jobId: z.number().int().positive(),
  resumeText: z.string().max(30000).optional(),
}).strict();
const contactSchema = z.object({
  name: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(254),
  category: z.enum(['support', 'press', 'sales', 'partnership', 'enterprise', 'other']),
  message: z.string().trim().min(10).max(3000),
}).strict();
const accountDeleteSchema = z.object({
  password: z.string().min(12).max(128),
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

function setSessionCookie(res, token, env, maxAge, cookieName = adminCookie, cookiePath = '/api/admin') {
  const secure = env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${cookieName}=${token}; HttpOnly; SameSite=Strict; Path=${cookiePath}; Max-Age=${maxAge}${secure}`);
}

function cookieValue(req, name) {
  return String(req.headers.cookie || '')
    .split(';')
    .map(part => part.trim())
    .find(part => part.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

function hashToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

async function passwordHash(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(password, salt, 64);
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

async function passwordMatches(password, storedHash) {
  const [algorithm, salt, expectedHex] = String(storedHash || '').split('$');
  if (algorithm !== 'scrypt' || !/^[a-f\d]{32}$/i.test(salt || '') || !/^[a-f\d]{128}$/i.test(expectedHex || '')) return false;
  const actual = await scrypt(password, salt, 64);
  return timingSafeEqual(actual, Buffer.from(expectedHex, 'hex'));
}

async function createCandidateSession(database, accountId, res, env) {
  const token = randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + sessionLifetimeMs);
  await database.query('DELETE FROM candidate_sessions WHERE account_id=$1 AND expires_at<=NOW()', [accountId]);
  await database.query(
    'INSERT INTO candidate_sessions(token_hash,account_id,expires_at) VALUES($1,$2,$3)',
    [hashToken(token), accountId, expiresAt],
  );
  setSessionCookie(res, token, env, sessionLifetimeMs / 1000, candidateCookie, '/api');
  return expiresAt;
}

function originAllowed(req, appOrigin) {
  const origin = req.get('origin');
  return !origin || origin === appOrigin;
}

async function requireCandidate(req, res, next) {
  if (!originAllowed(req, req.app.locals.appOrigin)) return res.sendStatus(403);
  const token = cookieValue(req, candidateCookie);
  if (!token) return res.status(401).json({ error: 'Sign in to continue' });
  try {
    const { rows } = await req.app.locals.pool.query(`
      SELECT a.id,a.email,p.full_name,p.location,p.desired_role,p.skills,p.resume_text
      FROM candidate_sessions s
      JOIN candidate_accounts a ON a.id=s.account_id
      LEFT JOIN candidate_profiles p ON p.account_id=a.id
      WHERE s.token_hash=$1 AND s.expires_at>NOW()
    `, [hashToken(token)]);
    if (!rows[0]) return res.status(401).json({ error: 'Session expired. Please sign in again.' });
    req.candidate = rows[0];
    return next();
  } catch (error) {
    console.error('Candidate session lookup failed:', error.message);
    return res.status(500).json({ error: 'Could not verify session' });
  }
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
  app.locals.appOrigin = appOrigin;

  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(cors({ origin: appOrigin, credentials: true }));
  app.use(express.json({ limit: '300kb' }));
  app.use('/api', rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));
  app.use(express.static(path.join(root, '../public')));

  app.post('/api/auth/signup',
    rateLimit({ windowMs: 15 * 60_000, limit: 8, standardHeaders: true, legacyHeaders: false }),
    async (req, res) => {
      if (!originAllowed(req, appOrigin)) return res.sendStatus(403);
      const parsed = credentialsSchema.safeParse(req.body);
      if (!parsed.success) return res.status(400).json({ error: 'Use a valid email and a password of at least 12 characters' });
      const email = parsed.data.email.toLowerCase();
      try {
        const digest = await passwordHash(parsed.data.password);
        const client = await database.connect();
        let account;
        try {
          await client.query('BEGIN');
          const result = await client.query(
            'INSERT INTO candidate_accounts(email,password_hash) VALUES($1,$2) RETURNING id,email',
            [email, digest],
          );
          account = result.rows[0];
          await client.query('INSERT INTO candidate_profiles(account_id) VALUES($1)', [account.id]);
          await client.query('COMMIT');
        } catch (error) {
          try {
            await client.query('ROLLBACK');
          } catch (rollbackError) {
            console.error('Could not roll back account creation:', rollbackError.message);
          }
          if (error.code === '23505') return res.status(409).json({ error: 'An account with this email already exists' });
          throw error;
        } finally {
          client.release();
        }
        const expiresAt = await createCandidateSession(database, account.id, res, env);
        return res.status(201).json({ user: { id: account.id, email: account.email, fullName: '' }, expiresAt });
      } catch (error) {
        console.error('Could not create candidate account:', error.message);
        return res.status(500).json({ error: 'Could not create account' });
      }
    });

  app.post('/api/auth/login',
    rateLimit({ windowMs: 15 * 60_000, limit: 10, standardHeaders: true, legacyHeaders: false }),
    async (req, res) => {
      if (!originAllowed(req, appOrigin)) return res.sendStatus(403);
      const parsed = credentialsSchema.safeParse(req.body);
      if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email and password' });
      try {
        const { rows } = await database.query(`
          SELECT a.id,a.email,a.password_hash,p.full_name
          FROM candidate_accounts a
          LEFT JOIN candidate_profiles p ON p.account_id=a.id
          WHERE a.email=$1
        `, [parsed.data.email.toLowerCase()]);
        const account = rows[0];
        if (!account || !await passwordMatches(parsed.data.password, account.password_hash)) {
          return res.status(401).json({ error: 'Email or password is incorrect' });
        }
        const expiresAt = await createCandidateSession(database, account.id, res, env);
        return res.json({ user: { id: account.id, email: account.email, fullName: account.full_name || '' }, expiresAt });
      } catch (error) {
        console.error('Candidate sign-in failed:', error.message);
        return res.status(500).json({ error: 'Could not sign in' });
      }
    });

  app.get('/api/auth/me', async (req, res) => {
    const token = cookieValue(req, candidateCookie);
    if (!token) return res.json({ user: null });
    try {
      const { rows } = await database.query(`
        SELECT a.id,a.email,p.full_name,p.location,p.desired_role,p.skills
        FROM candidate_sessions s
        JOIN candidate_accounts a ON a.id=s.account_id
        LEFT JOIN candidate_profiles p ON p.account_id=a.id
        WHERE s.token_hash=$1 AND s.expires_at>NOW()
      `, [hashToken(token)]);
      return res.json({ user: rows[0] || null });
    } catch (error) {
      console.error('Could not load candidate session:', error.message);
      return res.status(500).json({ error: 'Could not load account' });
    }
  });

  app.post('/api/auth/logout', async (req, res) => {
    if (!originAllowed(req, appOrigin)) return res.sendStatus(403);
    const token = cookieValue(req, candidateCookie);
    try {
      if (token) await database.query('DELETE FROM candidate_sessions WHERE token_hash=$1', [hashToken(token)]);
      setSessionCookie(res, '', env, 0, candidateCookie, '/api');
      return res.json({ ok: true });
    } catch (error) {
      console.error('Could not end candidate session:', error.message);
      return res.status(500).json({ error: 'Could not sign out' });
    }
  });

  app.delete('/api/auth/account', requireCandidate, async (req, res) => {
    const parsed = accountDeleteSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter your password to delete your account' });
    try {
      const { rows } = await database.query(
        'SELECT password_hash FROM candidate_accounts WHERE id=$1',
        [req.candidate.id],
      );
      if (!rows[0] || !await passwordMatches(parsed.data.password, rows[0].password_hash)) {
        return res.status(401).json({ error: 'Password is incorrect' });
      }
      await database.query('DELETE FROM candidate_accounts WHERE id=$1', [req.candidate.id]);
      setSessionCookie(res, '', env, 0, candidateCookie, '/api');
      return res.json({ ok: true, message: 'Account and saved profile data deleted' });
    } catch (error) {
      console.error('Could not delete candidate account:', error.message);
      return res.status(500).json({ error: 'Could not delete account' });
    }
  });

  app.get('/api/companies', async (_req, res) => {
    try {
      const { rows } = await database.query(`
        SELECT company_name,COUNT(*)::int AS active_jobs
        FROM jobs
        WHERE status='published' AND (expires_at IS NULL OR expires_at>NOW())
        GROUP BY company_name
      `);
      const counts = new Map(rows.map(row => [row.company_name.toLowerCase(), row.active_jobs]));
      return res.json({
        companies: sourceRegistry.map(source => ({
          name: source.company,
          companyType: source.companyType,
          market: source.market || source.focus,
          careersUrl: source.careersUrl,
          sourceType: source.ats,
          activeJobs: counts.get(source.company.toLowerCase()) || 0,
        })),
      });
    } catch (error) {
      console.error('Could not load verified company directory:', error.message);
      return res.status(500).json({ error: 'Could not load companies' });
    }
  });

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

  app.post('/api/contact',
    rateLimit({ windowMs: 60 * 60_000, limit: 5, standardHeaders: true, legacyHeaders: false }),
    async (req, res) => {
      if (!originAllowed(req, appOrigin)) return res.sendStatus(403);
      const parsed = contactSchema.safeParse(req.body);
      if (!parsed.success) return res.status(400).json({ error: 'Enter your name, a valid email and a message of at least 10 characters' });
      try {
        await database.query(
          'INSERT INTO contact_messages(name,email,category,message) VALUES($1,$2,$3,$4)',
          [parsed.data.name, parsed.data.email.toLowerCase(), parsed.data.category, parsed.data.message],
        );
        return res.status(202).json({ ok: true, message: 'Your message has been received' });
      } catch (error) {
        console.error('Could not save contact message:', error.message);
        return res.status(500).json({ error: 'Could not send your message' });
      }
    });

  app.get('/api/profile', requireCandidate, (req, res) => {
    const { id, email, full_name, location, desired_role, skills, resume_text } = req.candidate;
    return res.json({
      profile: {
        id, email, fullName: full_name || '', location: location || '',
        desiredRole: desired_role || '', skills: skills || [], resumeText: resume_text || '',
      },
    });
  });

  app.put('/api/profile', requireCandidate, async (req, res) => {
    const parsed = profileSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Profile fields are invalid' });
    const profile = parsed.data;
    const skills = [...new Set(profile.skills.map(skill => skill.trim()).filter(Boolean))].slice(0, 30);
    try {
      const { rows } = await database.query(`
        INSERT INTO candidate_profiles(account_id,full_name,location,desired_role,skills,resume_text,updated_at)
        VALUES($1,$2,$3,$4,$5,$6,NOW())
        ON CONFLICT(account_id) DO UPDATE SET
          full_name=EXCLUDED.full_name,location=EXCLUDED.location,desired_role=EXCLUDED.desired_role,
          skills=EXCLUDED.skills,resume_text=EXCLUDED.resume_text,updated_at=NOW()
        RETURNING full_name,location,desired_role,skills,resume_text
      `, [req.candidate.id, profile.fullName, profile.location, profile.desiredRole, skills, profile.resumeText]);
      return res.json({ profile: { id: req.candidate.id, email: req.candidate.email, fullName: rows[0].full_name, location: rows[0].location, desiredRole: rows[0].desired_role, skills: rows[0].skills, resumeText: rows[0].resume_text } });
    } catch (error) {
      console.error('Could not save candidate profile:', error.message);
      return res.status(500).json({ error: 'Could not save profile' });
    }
  });

  app.get('/api/saved-jobs', requireCandidate, async (req, res) => {
    try {
      const { rows } = await database.query(`
        SELECT j.id,j.title,j.company_name,j.company_url,j.apply_url,j.source_url,j.location,
          j.work_mode,j.employment_type,j.category,j.salary,j.description,j.published_at,
          j.first_seen_at,j.last_seen_at,j.career_level,j.company_type,j.source_name,j.is_verified,
          s.created_at AS saved_at
        FROM candidate_saved_jobs s JOIN jobs j ON j.id=s.job_id
        WHERE s.account_id=$1 AND j.status='published' AND (j.expires_at IS NULL OR j.expires_at>NOW())
        ORDER BY s.created_at DESC
      `, [req.candidate.id]);
      return res.json({ jobs: rows });
    } catch (error) {
      console.error('Could not load saved jobs:', error.message);
      return res.status(500).json({ error: 'Could not load saved jobs' });
    }
  });

  app.post('/api/jobs/:id/save', requireCandidate, async (req, res) => {
    const id = validId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid listing ID' });
    try {
      const { rows } = await database.query(`
        INSERT INTO candidate_saved_jobs(account_id,job_id)
        SELECT $1,id FROM jobs WHERE id=$2 AND status='published' AND (expires_at IS NULL OR expires_at>NOW())
        ON CONFLICT(account_id,job_id) DO NOTHING
        RETURNING job_id
      `, [req.candidate.id, id]);
      if (!rows[0]) {
        const exists = await database.query(
          'SELECT 1 FROM candidate_saved_jobs WHERE account_id=$1 AND job_id=$2',
          [req.candidate.id, id],
        );
        if (!exists.rows[0]) return res.status(404).json({ error: 'Listing is no longer available' });
      }
      return res.status(201).json({ ok: true, saved: true, jobId: id });
    } catch (error) {
      console.error('Could not save listing:', error.message);
      return res.status(500).json({ error: 'Could not save listing' });
    }
  });

  app.delete('/api/jobs/:id/save', requireCandidate, async (req, res) => {
    const id = validId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid listing ID' });
    try {
      await database.query('DELETE FROM candidate_saved_jobs WHERE account_id=$1 AND job_id=$2', [req.candidate.id, id]);
      return res.json({ ok: true, saved: false, jobId: id });
    } catch (error) {
      console.error('Could not remove saved listing:', error.message);
      return res.status(500).json({ error: 'Could not remove saved listing' });
    }
  });

  app.post('/api/profile/ats-score', requireCandidate, async (req, res) => {
    const parsed = atsScoreSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Choose a valid job and provide resume text' });
    try {
      const { rows } = await database.query(`
        SELECT title,category,description FROM jobs
        WHERE id=$1 AND status='published' AND (expires_at IS NULL OR expires_at>NOW())
      `, [parsed.data.jobId]);
      if (!rows[0]) return res.status(404).json({ error: 'Listing is no longer available' });
      const resumeText = parsed.data.resumeText ?? req.candidate.resume_text ?? '';
      if (resumeText.trim().length < 60) return res.status(400).json({ error: 'Add at least 60 characters of resume text to your profile or this form' });
      return res.json({ result: scoreResume(resumeText, rows[0]) });
    } catch (error) {
      console.error('Could not score resume:', error.message);
      return res.status(500).json({ error: 'Could not score resume' });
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
    sql += " ORDER BY CASE WHEN company_type='Startup' THEN 0 ELSE 1 END, published_at DESC NULLS LAST, created_at DESC LIMIT 300";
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

  app.get('/api/admin/contact-messages', async (_req, res) => {
    try {
      const { rows } = await database.query(`
        SELECT id,name,email,category,message,status,created_at
        FROM contact_messages WHERE status='open'
        ORDER BY created_at ASC LIMIT 200
      `);
      return res.json({ messages: rows });
    } catch (error) {
      console.error('Could not load contact messages:', error.message);
      return res.status(500).json({ error: 'Could not load messages' });
    }
  });

  app.post('/api/admin/contact-messages/:id/resolve', async (req, res) => {
    const id = validId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid message ID' });
    try {
      const { rows } = await database.query(
        "UPDATE contact_messages SET status='resolved' WHERE id=$1 AND status='open' RETURNING id",
        [id],
      );
      if (!rows[0]) return res.status(404).json({ error: 'Open message not found' });
      return res.json({ ok: true, id: rows[0].id });
    } catch (error) {
      console.error('Could not resolve contact message:', error.message);
      return res.status(500).json({ error: 'Could not resolve message' });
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
