import test from 'node:test';
import assert from 'node:assert/strict';
import { scoreResume } from '../src/ats.js';

const job = {
  title: 'Frontend Engineer Intern',
  category: 'Engineering',
  description: 'Build React interfaces with JavaScript and testing. Collaborate with product designers.',
};

test('resume score explains missing sections and job-specific terms', () => {
  const result = scoreResume('I am a student interested in software development.', job);
  assert.equal(result.score >= 0 && result.score <= 100, true);
  assert.ok(result.suggestions.some(suggestion => suggestion.includes('sections')));
  assert.ok(result.breakdown.roleKeywords.missing.includes('react'));
  assert.match(result.disclaimer, /not an employer ATS result/);
});

test('resume with relevant evidence earns a stronger transparent checklist score', () => {
  const resume = `SUMMARY
Frontend intern skilled in React, JavaScript and product design.
EXPERIENCE
Built and launched React interfaces; improved task completion by 25%.
EDUCATION
Bachelor degree in computer science.
SKILLS
React, JavaScript, testing, product design.
PROJECTS
Created accessible user interfaces with automated tests.
Email: candidate@example.in`;
  const result = scoreResume(resume, job);
  assert.ok(result.score > scoreResume('I like coding and technology.', job).score);
  assert.equal(result.breakdown.structure.found.length, 5);
  assert.ok(result.breakdown.roleKeywords.matched.includes('react'));
  assert.equal(result.breakdown.contact.emailFound, true);
});
