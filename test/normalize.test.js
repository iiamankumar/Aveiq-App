import test from 'node:test';
import assert from 'node:assert/strict';
import {
  cleanText,
  classifyCareerLevel,
  isDirectEmployerApplyUrl,
  isValidHttpsUrl,
  normalizePosting,
} from '../src/normalize.js';

test('cleans HTML descriptions and decodes nested entities', () => {
  assert.equal(cleanText('<p>Hello&nbsp;<b>India</b> &amp; world<script>bad()</script></p>'), 'Hello India & world');
  assert.equal(cleanText('&amp;amp;lt;p&amp;amp;gt;Greenhouse role&amp;amp;lt;/p&amp;amp;gt;'), 'Greenhouse role');
  assert.equal(cleanText('<style>hidden</style><!-- comment -->Visible'), 'Visible');
});

test('normalizes a Lever internship without inventing salary or publication date', () => {
  const job = normalizePosting({
    id: '123',
    text: 'Software Intern',
    categories: { location: 'Bengaluru, India', commitment: 'Internship', team: 'Engineering' },
    workplaceType: 'hybrid',
    descriptionPlain: 'A'.repeat(80),
    hostedUrl: 'https://jobs.lever.co/meesho/123',
    applyUrl: 'https://jobs.lever.co/meesho/123/apply',
  }, { type: 'lever', slug: 'meesho' }, {
    meesho: { name: 'Meesho', url: 'https://www.meesho.io/', companyType: 'Startup' },
  });
  assert.equal(job.company, 'Meesho');
  assert.equal(job.mode, 'Hybrid');
  assert.equal(job.type, 'Internship');
  assert.equal(job.careerLevel, 'internship');
  assert.equal(job.companyType, 'Startup');
  assert.equal(job.salary, null);
  assert.equal(job.publishedAt, null);
  assert.equal(job.applyUrl, 'https://jobs.lever.co/meesho/123/apply');
});

test('accepts safe HTTPS domains and rejects unsafe or deceptive URLs', () => {
  assert.equal(isValidHttpsUrl('https://jobs.lever.co/meesho/123'), true);
  assert.equal(isValidHttpsUrl('http://jobs.lever.co/meesho/123'), false);
  assert.equal(isValidHttpsUrl('https://localhost/admin'), false);
  assert.equal(isValidHttpsUrl('https://127.0.0.1/admin'), false);
  assert.equal(isValidHttpsUrl('https://[::1]/admin'), false);
  assert.equal(isValidHttpsUrl('https://192.168.1.20/admin'), false);
  assert.equal(isValidHttpsUrl('https://user:password@example.com'), false);
});

test('normalizes Greenhouse and Ashby source fields without inferring missing details', () => {
  const greenhouse = normalizePosting({
    id: 42,
    title: 'Backend Engineer',
    location: { name: 'Pune, India' },
    content: '<p>Build services and APIs.</p>'.repeat(5),
    absolute_url: 'https://boards.greenhouse.io/example/jobs/42',
  }, { type: 'greenhouse', slug: 'example' }, { example: { name: 'Example Co' } });
  assert.equal(greenhouse.company, 'Example Co');
  assert.equal(greenhouse.mode, 'Not specified');
  assert.equal(greenhouse.applyUrl, 'https://boards.greenhouse.io/example/jobs/42');

  const ashby = normalizePosting({
    id: 'abc',
    title: 'Product Intern',
    location: 'Remote - India',
    isRemote: true,
    employmentType: 'Internship',
    descriptionPlain: 'A'.repeat(100),
    jobUrl: 'https://jobs.ashbyhq.com/example/abc',
    applyUrl: 'https://jobs.ashbyhq.com/example/abc/application',
  }, { type: 'ashby', slug: 'example' }, { example: { name: 'Example Co' } });
  assert.equal(ashby.type, 'Internship');
  assert.equal(ashby.mode, 'Remote');
  assert.equal(ashby.sourceUrl, 'https://jobs.ashbyhq.com/example/abc');
});

test('classifies early-career opportunities conservatively', () => {
  assert.equal(classifyCareerLevel('Software Engineering Intern', 'Build features'), 'internship');
  assert.equal(classifyCareerLevel('Software Engineer', 'Collaborate with our internship programme'), 'unspecified');
  assert.equal(classifyCareerLevel('Graduate Engineer Trainee', 'Campus hiring'), 'fresher');
  assert.equal(classifyCareerLevel('Junior Data Analyst', '0-1 years experience'), 'fresher');
  assert.equal(classifyCareerLevel('Senior Backend Engineer', '5+ years experience'), 'experienced');
  assert.equal(classifyCareerLevel('Product Designer', 'Experience preferred'), 'unspecified');
});

test('direct application links must be on the company domain or a recognized ATS', () => {
  assert.equal(isDirectEmployerApplyUrl('https://careers.example.in/jobs/1', 'https://example.in'), true);
  assert.equal(isDirectEmployerApplyUrl('https://jobs.lever.co/example/1', 'https://example.in'), true);
  assert.equal(isDirectEmployerApplyUrl('https://random-aggregator.example/role', 'https://example.in'), false);
  assert.equal(isDirectEmployerApplyUrl('https://jobs.lever.co/example/1', 'http://example.in'), false);
});
