import { isIP } from 'node:net';

const entities = {
  '&nbsp;': ' ',
  '&amp;': '&',
  '&quot;': '"',
  '&apos;': "'",
  '&#39;': "'",
  '&lt;': '<',
  '&gt;': '>',
};

function decodeEntities(value) {
  return value
    .replace(/&(?:nbsp|amp|quot|apos|lt|gt);|&#(?:\d+|x[\da-f]+);/gi, entity => {
      const named = entities[entity.toLowerCase()];
      if (named !== undefined) return named;
      const code = entity[2]?.toLowerCase() === 'x'
        ? Number.parseInt(entity.slice(3, -1), 16)
        : Number.parseInt(entity.slice(2, -1), 10);
      return Number.isInteger(code) && code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff)
        ? String.fromCodePoint(code)
        : ' ';
    });
}

export function cleanText(value = '') {
  let text = String(value);
  for (let pass = 0; pass < 3; pass += 1) {
    const decoded = decodeEntities(text);
    if (decoded === text) break;
    text = decoded;
  }
  return text
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function asString(value) {
  if (typeof value === 'string') return value.trim();
  if (value && typeof value === 'object') return String(value.name || value.label || '').trim();
  return '';
}

function inferMode(raw, location) {
  const workplace = String(raw.workplaceType || raw.workplace_type || raw.workplace || '').toLowerCase();
  if (workplace.includes('hybrid') || /\bhybrid\b/i.test(location)) return 'Hybrid';
  if (workplace.includes('remote') || raw.isRemote === true || raw.is_remote === true || /\bremote\b/i.test(location)) return 'Remote';
  if (/on[- ]?site|office/.test(workplace)) return 'On-site';
  return 'Not specified';
}

function inferType(raw) {
  const value = String(raw.employmentType || raw.commitment || raw.categories?.commitment || raw.type || raw.title || raw.text || '').toLowerCase();
  if (/intern|co.?op|apprentice/.test(value)) return 'Internship';
  if (/part/.test(value)) return 'Part-time';
  if (/contract|temporary|freelance/.test(value)) return /freelance/.test(value) ? 'Freelance' : 'Contract';
  if (/full.?time/.test(value)) return 'Full-time';
  return 'Not specified';
}

export function classifyCareerLevel(title = '', description = '', employmentType = 'Not specified') {
  const titleText = String(title).toLowerCase();
  const text = `${titleText} ${String(description).toLowerCase()}`;
  if (employmentType === 'Internship' || /\b(intern(ship)?|co.?op|apprentice(ship)?)\b/.test(titleText)) return 'internship';
  if (/\b(fresher|new grad(uate)?|graduate trainee|graduate program(me)?|campus hire|entry[- ]level|early career|trainee)\b/.test(text)) return 'fresher';
  if (/\b(0\s*[-–to]+\s*1\s*years?|0\s*[-–to]+\s*2\s*years?|no prior experience|no experience required|up to 1 year|up to 2 years)\b/.test(text)) return 'fresher';
  if (/\b(junior|associate engineer|engineer i|analyst i)\b/.test(titleText)) return 'early_career';
  if (/\b(senior|lead|principal|staff|director|head of|manager)\b/.test(titleText) || /\b(3\+? years?|4\+? years?|5\+? years?|minimum of 3 years)\b/.test(text)) return 'experienced';
  return 'unspecified';
}

export function normalizePosting(raw, board, companyMap = {}) {
  const companyMeta = companyMap[board.slug] || {};
  const title = asString(raw.title || raw.text);
  const company = asString(raw.company_name || raw.companyName || companyMeta.name || board.slug);
  const location = asString(raw.location?.name || raw.location || raw.categories?.location || raw.locationName) || 'Location not specified';
  const description = cleanText(raw.content || raw.descriptionPlain || raw.description || raw.descriptionHtml || raw.description_html || '');
  const applyUrl = raw.applyUrl || raw.apply_url || raw.applicationUrl || raw.absolute_url || raw.jobUrl || raw.job_url || raw.hostedUrl;
  const sourceUrl = raw.hostedUrl || raw.absolute_url || raw.jobUrl || raw.job_url || raw.url || applyUrl;
  const externalId = String(raw.id || raw.requisitionId || raw.jobId || sourceUrl || `${title}:${location}`);
  const rawPublishedAt = raw.first_published || raw.publishedAt || raw.published_at || raw.createdAt || raw.created_at || null;
  const parsedPublishedAt = rawPublishedAt ? new Date(rawPublishedAt) : null;
  const salaryValue = raw.compensation?.scrapeableCompensationSalarySummary || raw.salaryRange?.text || raw.salaryRange || raw.salary || raw.compensation?.summary || null;
  const category = raw.department || raw.team || raw.categories?.team || raw.categories?.department || null;
  const type = inferType(raw);

  return {
    externalId,
    title,
    company,
    companyUrl: companyMeta.url || null,
    companyType: companyMeta.companyType || 'Employer',
    location,
    mode: inferMode(raw, location),
    type,
    careerLevel: classifyCareerLevel(title, description, type),
    description: description.slice(0, 20000),
    applyUrl,
    sourceUrl,
    publishedAt: parsedPublishedAt && !Number.isNaN(parsedPublishedAt.getTime()) ? parsedPublishedAt : null,
    category: asString(category) || null,
    salary: typeof salaryValue === 'string' ? salaryValue.slice(0, 120) : null,
  };
}

function isUnsafeIpv4(host) {
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some(part => !Number.isInteger(part) || part < 0 || part > 255)) return true;
  const [a, b] = parts;
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 0 || b === 168)) ||
    (a === 198 && (b === 18 || b === 19));
}

export function isValidHttpsUrl(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password) return false;
    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return false;
    const ipVersion = isIP(host);
    if (ipVersion === 6) return false;
    if (ipVersion === 4) return !isUnsafeIpv4(host);
    return host.includes('.') && !host.endsWith('.test');
  } catch {
    return false;
  }
}

export function isDirectEmployerApplyUrl(applyValue, companyValue) {
  try {
    if (!isValidHttpsUrl(applyValue) || !isValidHttpsUrl(companyValue)) return false;
    const apply = new URL(applyValue);
    const company = new URL(companyValue);
    const applyHost = apply.hostname.toLowerCase().replace(/^www\./, '');
    const companyHost = company.hostname.toLowerCase().replace(/^www\./, '');
    const atsHosts = ['lever.co', 'greenhouse.io', 'ashbyhq.com', 'workable.com', 'smartrecruiters.com', 'jobvite.com', 'myworkdayjobs.com', 'workday.com'];
    return applyHost === companyHost || applyHost.endsWith(`.${companyHost}`) ||
      atsHosts.some(host => applyHost === host || applyHost.endsWith(`.${host}`));
  } catch {
    return false;
  }
}
