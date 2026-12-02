const stopWords = new Set([
  'about', 'across', 'after', 'against', 'among', 'and', 'any', 'are', 'based',
  'been', 'before', 'being', 'between', 'both', 'build', 'building', 'can', 'candidate',
  'company', 'create', 'develop', 'development', 'different', 'each', 'either', 'enable',
  'ensure', 'etc', 'excellent', 'experience', 'find', 'first', 'for', 'from', 'full',
  'have', 'help', 'here', 'high', 'into', 'join', 'looking', 'make', 'more', 'most',
  'must', 'need', 'new', 'our', 'over', 'people', 'per', 'role', 'should', 'skills',
  'some', 'such', 'team', 'their', 'them', 'then', 'there', 'these', 'they', 'this',
  'through', 'under', 'using', 'various', 'very', 'what', 'when', 'where', 'which',
  'while', 'will', 'with', 'within', 'work', 'working', 'would', 'you', 'your',
  'responsibilities', 'requirements', 'preferred', 'required', 'qualification',
]);

const resumeSections = [
  { name: 'Summary', pattern: /\b(summary|profile|objective|about me)\b/i },
  { name: 'Experience', pattern: /\b(experience|employment|work history|internship)\b/i },
  { name: 'Education', pattern: /\b(education|academic|university|college)\b/i },
  { name: 'Skills', pattern: /\b(skills|technologies|technical expertise|proficiencies)\b/i },
  { name: 'Projects', pattern: /\b(projects|selected work|portfolio)\b/i },
  { name: 'Achievements', pattern: /\b(achievements|certifications|awards|leadership)\b/i },
];

function words(value) {
  return String(value || '').toLowerCase().match(/[a-z][a-z0-9+#.-]{2,}/g) || [];
}

function keywordSet(title, category, description) {
  const counts = new Map();
  for (const word of words(`${title} ${title} ${category || ''} ${description}`)) {
    const normalized = word.replace(/[.-]+$/, '');
    if (normalized.length < 3 || stopWords.has(normalized) || /^\d+$/.test(normalized)) continue;
    counts.set(normalized, (counts.get(normalized) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))
    .slice(0, 12)
    .map(([word]) => word);
}

function hasWord(text, word) {
  const escaped = word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(^|[^a-z0-9])${escaped}(?=$|[^a-z0-9])`, 'i').test(text);
}

export function scoreResume(resumeText, job) {
  const resume = String(resumeText || '').trim();
  const normalized = resume.toLowerCase();
  const keywords = keywordSet(job.title, job.category, job.description);
  const matched = keywords.filter(word => hasWord(normalized, word));
  const missing = keywords.filter(word => !hasWord(normalized, word));
  const sections = resumeSections.filter(section => section.pattern.test(resume)).map(section => section.name);
  const impactVerbCount = (resume.match(/\b(achieved|automated|built|created|delivered|designed|developed|improved|increased|launched|led|reduced|shipped|streamlined)\b/gi) || []).length;
  const measurableEvidence = /\b\d+(?:\.\d+)?\s*(?:%|percent|users|customers|projects|hours|days|weeks|months|years|x|k|m)?\b/i.test(resume);
  const wordCount = words(resume).length;

  const sectionsScore = Math.round(Math.min(sections.length / 5, 1) * 25);
  const keywordScore = keywords.length ? Math.round((matched.length / keywords.length) * 40) : 0;
  const impactScore = (impactVerbCount > 0 ? 8 : 0) + (measurableEvidence ? 7 : 0);
  const lengthScore = wordCount >= 250 && wordCount <= 900 ? 10 : wordCount >= 120 && wordCount <= 1200 ? 7 : wordCount >= 60 ? 4 : 0;
  const contactScore = /\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b/i.test(resume) ? 5 : 0;
  const score = Math.min(100, sectionsScore + keywordScore + impactScore + lengthScore + contactScore);

  const suggestions = [];
  if (sections.length < 5) suggestions.push(`Add clear sections; consider Summary, Experience, Education, Skills and Projects. Found: ${sections.join(', ') || 'none detected'}.`);
  if (missing.length) suggestions.push(`If you have these skills, show evidence for relevant job terms: ${missing.slice(0, 8).join(', ')}.`);
  if (!impactVerbCount) suggestions.push('Start experience and project bullets with specific action verbs and describe your contribution.');
  if (!measurableEvidence) suggestions.push('Add truthful measurable outcomes (for example users reached, time saved or project scale); never invent metrics.');
  if (wordCount < 120) suggestions.push('Add relevant project, education and experience detail; the text provided may be too short to assess.');
  if (wordCount > 1200) suggestions.push('Make the resume more concise and prioritize details relevant to this role.');
  if (!contactScore) suggestions.push('Include a professional contact email in the resume.');
  if (!suggestions.length) suggestions.push('Your resume has a useful structure and relevant terms. Tailor examples to the role and proofread before applying.');

  return {
    score,
    label: score >= 80 ? 'Strong match' : score >= 60 ? 'Promising' : score >= 40 ? 'Needs tailoring' : 'More detail needed',
    disclaimer: 'This is a transparent text-based checklist, not an employer ATS result or a prediction of interviews. Job requirements and resume evidence are compared literally.',
    breakdown: {
      structure: { score: sectionsScore, outOf: 25, found: sections },
      roleKeywords: { score: keywordScore, outOf: 40, matched, missing },
      impactAndEvidence: { score: impactScore, outOf: 15, actionVerbsFound: impactVerbCount, measurableEvidence },
      length: { score: lengthScore, outOf: 10, wordCount },
      contact: { score: contactScore, outOf: 5, emailFound: contactScore > 0 },
    },
    suggestions,
  };
}
