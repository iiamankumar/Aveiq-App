import 'dotenv/config';
import pg from 'pg';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { Pool } = pg;
const root = path.dirname(fileURLToPath(import.meta.url));

async function initializeDatabase() {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');
  const schema = await readFile(path.join(root, '../db/schema.sql'), 'utf8');
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
  });
  try {
    await pool.query(schema);
    console.log('Database schema initialized.');
  } finally {
    await pool.end();
  }
}

initializeDatabase().catch(error => {
  console.error('Database initialization failed:', error.message);
  process.exitCode = 1;
});
