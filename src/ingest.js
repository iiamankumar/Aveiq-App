import 'dotenv/config';
import pg from 'pg';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDirectEmployerApplyUrl, isValidHttpsUrl, normalizePosting } from './normalize.js';

const { Pool } = pg;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});
const root = path.dirname(fileURLToPath(import.meta.url));
const registry = JSON.parse(await readFile(path.join(root, '../data/verified-company-sources.json'), 'utf8'));

function parseCompanyMap() {
  let custom;
  try {
    custom = JSON.parse(process.env.COMPANY_SOURCE_MAP || '{}');
  } catch {
    throw new Error('COMPANY_SOURCE_MAP must be valid JSON');
  }
  if (!custom || Array.isArray(custom) || typeof custom !== 'object') {
    throw new Error('COMPANY_SOURCE_MAP must be a JSON object');
  }
  const defaults = Object.fromEntries(registry.map(source => [source.board, {
    name: source.company,
    url: source.careersUrl,
    companyType: source.companyType,
  }]));
  return Object.fromEntries([...new Set([...Object.keys(defaults), ...Object.keys(custom)])]
    .map(key => [key, { ...(defaults[key] || {}), ...(custom[key] || {}) }]));
}

const companyMap = parseCompanyMap();
const boards = [
  ...String(process.env.GREENHOUSE_BOARDS || '').split(',').map(value => value.trim()).filter(Boolean).map(slug => ({ type: 'greenhouse', slug })),
  ...String(process.env.LEVER_BOARDS || registry.map(source => source.board).join(',')).split(',').map(value => value.trim()).filter(Boolean).map(slug => ({ type: 'lever', slug })),
  ...String(process.env.ASHBY_BOARDS || '').split(',').map(value => value.trim()).filter(Boolean).map(slug => ({ type: 'ashby', slug })),
];
const sleep = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

async function fetchJson(url, attempts = 3) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      const response = await fetch(url, {
        headers: { accept: 'application/json', 'user-agent': 'AveiqJobBoard/1.0 (+https://aveiq.in)' },
        signal: AbortSignal.timeout(25000),
      });
      if (!response.ok) throw new Error(`Source returned HTTP ${response.status}`);
      return await response.json();
    } catch (error) {
      lastError = error;
      if (attempt < attempts - 1) await sleep(700 * (2 ** attempt));
    }
  }
  throw lastError;
}

async function fetchBoard(board) {
  const encodedSlug = encodeURIComponent(board.slug);
  const endpoints = {
    greenhouse: `https://boards-api.greenhouse.io/v1/boards/${encodedSlug}/jobs?content=true`,
    lever: `https://api.lever.co/v0/postings/${encodedSlug}?mode=json`,
    ashby: `https://api.ashbyhq.com/posting-api/job-board/${encodedSlug}?includeCompensation=true`,
  };
  const payload = await fetchJson(endpoints[board.type]);
  const postings = board.type === 'lever' ? payload : payload.jobs || [];
  if (!Array.isArray(postings)) throw new Error('Unexpected source response format');
  return postings.filter(raw => raw.isListed !== false)
    .map(raw => normalizePosting(raw, board, companyMap))
    .filter(job => job.title && job.company && job.description.length >= 60 &&
      isValidHttpsUrl(job.applyUrl) && isValidHttpsUrl(job.sourceUrl) &&
      isDirectEmployerApplyUrl(job.applyUrl, job.companyUrl));
}

async function saveBoard(board) {
  const sourceKey = `${board.type}:${board.slug}`;
  const sourceName = `${board.slug} · ${board.type}`;
  const startedAt = new Date();
  const postings = await fetchBoard(board);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [sourceKey]);
    for (const job of postings) {
      await client.query(`
        INSERT INTO jobs (
          external_id, source_key, source_name, source_url, title, company_name,
          company_url, apply_url, location, work_mode, employment_type, category,
          salary, description, published_at, first_seen_at, last_seen_at,
          career_level, company_type, is_verified, status
        ) VALUES (
          $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NOW(),NOW(),$16,$17,TRUE,'published'
        )
        ON CONFLICT (source_key, external_id) DO UPDATE SET
          source_name=EXCLUDED.source_name, source_url=EXCLUDED.source_url,
          title=EXCLUDED.title, company_name=EXCLUDED.company_name,
          company_url=COALESCE(EXCLUDED.company_url,jobs.company_url),
          apply_url=EXCLUDED.apply_url, location=EXCLUDED.location,
          work_mode=EXCLUDED.work_mode, employment_type=EXCLUDED.employment_type,
          category=EXCLUDED.category, salary=COALESCE(EXCLUDED.salary,jobs.salary),
          description=EXCLUDED.description, career_level=EXCLUDED.career_level,
          company_type=EXCLUDED.company_type, published_at=COALESCE(EXCLUDED.published_at,jobs.published_at),
          last_seen_at=NOW(), is_verified=TRUE, status='published', updated_at=NOW()
      `, [
        job.externalId, sourceKey, sourceName, job.sourceUrl, job.title, job.company,
        job.companyUrl, job.applyUrl, job.location, job.mode, job.type, job.category,
        job.salary, job.description, job.publishedAt, job.careerLevel, job.companyType,
      ]);
    }
    const activeIds = postings.map(job => job.externalId);
    await client.query(`
      UPDATE jobs SET status='expired', updated_at=NOW()
      WHERE source_key=$1 AND status='published' AND NOT (external_id = ANY($2::text[]))
    `, [sourceKey, activeIds]);
    await client.query(`
      INSERT INTO source_syncs(source_key, source_name, status, fetched_count, started_at, completed_at)
      VALUES($1,$2,'success',$3,$4,NOW())
    `, [sourceKey, sourceName, postings.length, startedAt]);
    await client.query('COMMIT');
    return { sourceKey, count: postings.length, status: 'success' };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function main() {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');
  if (!boards.length) {
    console.log('No company boards configured. Add only verified employer ATS slugs to the environment.');
    return;
  }

  const results = [];
  for (const board of boards) {
    const sourceKey = `${board.type}:${board.slug}`;
    const sourceName = `${board.slug} · ${board.type}`;
    try {
      const result = await saveBoard(board);
      results.push(result);
      console.log(`Synced ${result.sourceKey}: ${result.count} active postings`);
    } catch (error) {
      console.error(`Source failed ${sourceKey}: ${error.message}`);
      await pool.query(`
        INSERT INTO source_syncs(source_key, source_name, status, fetched_count, error_message, started_at, completed_at)
        VALUES($1,$2,'failed',0,$3,NOW(),NOW())
      `, [sourceKey, sourceName, String(error.message).slice(0, 500)]).catch(logError => {
        console.error(`Could not record source failure ${sourceKey}: ${logError.message}`);
      });
      results.push({ sourceKey, status: 'failed' });
    }
  }
  console.log(`Ingestion finished: ${results.filter(result => result.status === 'success').length}/${boards.length} sources successful.`);
  if (results.every(result => result.status === 'failed')) process.exitCode = 1;
}

main()
  .catch(error => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(() => pool.end());
