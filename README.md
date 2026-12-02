# Aveiq — India-first jobs and internships

Aveiq is a direct-source job discovery app whose strongest category is verified internships, fresher roles and early-career jobs at Indian startups hiring in India. It includes a responsive candidate site, PostgreSQL-backed accounts and profiles, saved jobs, a transparent role-specific resume checklist, employer submissions, protected moderation and scheduled source ingestion.

**Trust promise:** no invented listings, no fees to apply through Aveiq, and application links to the employer or a recognised applicant-tracking system. An “Official careers feed” label means a listing came from a configured employer ATS board; it is not a guarantee that a vacancy remains open or that an employer's claims are independently verified. Employer submissions remain unpublished until reviewed and are labelled separately.

## Run locally

1. Install Node.js 20+ and PostgreSQL, then create a database named `aveiq`.
2. Create a private, untracked `.env` file and set `DATABASE_URL`, a random `ADMIN_SECRET` (at least 32 characters), `APP_ORIGIN` and `INGEST_SECRET`.
3. Run `npm ci`.
4. Create the tables with `npm run db:init`.
5. Start with `npm run dev`, then open `http://localhost:3000`. Admin review is at `/admin`.
6. Run `npm test` for URL safety, career classification and posting normalization tests.

`npm run db:init` applies the idempotent starter schema. Back up the database before applying schema changes to a populated production database.

## Deploy a live demo

The repository includes a Render Blueprint. [Deploy Aveiq to Render](https://render.com/deploy?repo=https://github.com/iiamankumar/Aveiq-App) and review the resources before creating them. The Blueprint generates the admin and ingestion secrets, initializes the schema at startup, uses the Render service URL for same-origin security, and deploys new commits automatically. After the first deployment, open the service URL and sign in at `/admin` using the generated `ADMIN_SECRET` from the Render dashboard.

The Blueprint uses Render's free web and PostgreSQL plans to make a no-cost demo possible. Free web services can sleep when idle, and free PostgreSQL databases expire after 30 days and have no backups. Do not put real candidate or employer data there; upgrade to a durable database plan and configure backups before production.

Candidate sign-in supports email/password. GitHub and Google OAuth are enabled only after their client credentials are configured in Render (`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`). Register these callback URLs with each provider, replacing the host with the deployed Render service URL:

- GitHub: `https://YOUR-SERVICE.onrender.com/api/auth/github/callback`
- Google: `https://YOUR-SERVICE.onrender.com/api/auth/google/callback`

For Google, also add the deployed service origin as an authorized JavaScript origin. The app requests verified email, uses OAuth state and PKCE, and stores provider identities separately from candidate passwords. The sign-in buttons appear only for providers with both credentials configured. Existing verified-email accounts can use OAuth to connect that provider.

For scheduled ingestion, add the deployed base URL (without a trailing slash) as the GitHub Actions repository variable `AVEIQ_APP_URL`, and copy the generated `INGEST_SECRET` into the repository Actions secret `AVEIQ_INGEST_SECRET`. Run the “Refresh official job sources” workflow manually after setup; later runs trigger ingestion over HTTPS without exposing the database URL to GitHub Actions. The trigger returns before the background import completes; check the site’s last successful source refresh after the first run.

No environment files are stored in this repository. Git ignores `.env*`; create a local `.env` file only on your machine, and use Render's secret environment variables and GitHub Actions secrets for deployed credentials.

## Official company sources

The source registry is `data/verified-company-sources.json`; it configures Lever boards for Meesho, Drivetrain, Dozee, Merkle Science, Hevo Data, Fam and Wayground, plus Ashby boards for Atlys, Airbound, CynLr and Sarvam AI. Source categories describe curated employer career feeds; individual roles may not all be entry-level or India-located. The importer fetches public ATS feeds; it does not scrape LinkedIn, Internshala, YC Work at a Startup or Wellfound. Aveiq publishes only listings actually present in successful configured feeds; it never manufactures listings to inflate counts. The default feed filters to startups and early-career roles; candidates can broaden either filter.

Only add a board after confirming its identifier on the employer's own careers page. Set comma-separated `GREENHOUSE_BOARDS`, `LEVER_BOARDS` or `ASHBY_BOARDS`. For each added board, also provide its company name and official careers URL in `COMPANY_SOURCE_MAP`, for example:

```env
LEVER_BOARDS=meesho,verified-employer-board
COMPANY_SOURCE_MAP={"verified-employer-board":{"name":"Example","url":"https://example.in/careers","companyType":"Startup"}}
```

The direct-application validator accepts company-hosted URLs and links on supported ATS domains (Lever, Greenhouse, Ashby, Workable, SmartRecruiters, Jobvite and Workday). This technical filter plus human review is not an impersonation guarantee.

## Daily refresh

`.github/workflows/ingest.yml` runs at 02:20 and 14:20 UTC (07:50 and 19:50 India Standard Time), and can be run manually. Configure `AVEIQ_APP_URL` as a GitHub Actions repository variable and `AVEIQ_INGEST_SECRET` as a repository secret. The API also exposes `POST /api/admin/ingest`, protected by `x-ingest-secret`; never put that secret in browser code.

A successful complete board fetch is authoritative: postings no longer present are marked expired. A failed board fetch never expires its existing listings. Source dates, salaries, work modes and employment types are not guessed when omitted. Career stage is conservatively inferred from explicit source wording; ambiguous roles stay unspecified.

## API

- `GET /api/health` — service and database health.
- `GET /api/jobs` — published, active jobs; supports `q`, `location`, `mode`, `type`, `career` and `companyType`. `career=early-career` includes internships, fresher and early-career roles.
- `GET /api/jobs/:id` — active job details.
- `GET /api/companies` — curated verified company career sources and live listing counts.
- `POST /api/auth/signup`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`, `DELETE /api/auth/account` — candidate accounts and sessions. Passwords use scrypt hashes; sessions use HttpOnly cookies.
- `GET /api/auth/providers`, `GET /api/auth/github`, `GET /api/auth/google` — configured social sign-in providers and OAuth starts; callbacks are `/api/auth/{provider}/callback`.
- `GET /api/profile`, `PUT /api/profile` — private candidate profile and resume text.
- `GET /api/saved-jobs`, `POST /api/jobs/:id/save`, `DELETE /api/jobs/:id/save` — account-synced saved jobs.
- `POST /api/profile/ats-score` — transparent rule-based comparison of profile resume text with an active job description. This is not a third-party ATS result or hiring prediction.
- `POST /api/jobs/:id/report` — flag a listing for moderation.
- `POST /api/employer/jobs` — submit a job for review.
- `POST /api/contact` — store support, press, hiring and partnership enquiries for private review.
- `POST /api/admin/session` / `DELETE /api/admin/session` — sign in / out.
- `GET /api/admin/submissions`, `POST /api/admin/jobs/:id/approve`, `POST /api/admin/jobs/:id/reject` — employer moderation.
- `GET /api/admin/reports`, `POST /api/admin/reports/:id/resolve`, `POST /api/admin/reports/:id/dismiss`, `POST /api/admin/jobs/:id/expire` — candidate-report moderation.
- `GET /api/admin/contact-messages`, `POST /api/admin/contact-messages/:id/resolve` — protected contact-message inbox.
- `POST /api/admin/ingest` — trigger a trusted ingestion run.

## Before a public production launch

Configure HTTPS, durable managed PostgreSQL, backups, monitoring and error reporting. Verify the first scheduled ingestion against the hosted database and add sources only after checking employer pages and provider terms. Add candidate email verification and password reset, employer email/domain verification, a full privacy policy, terms, takedown procedures, audit trails and a human-review SLA. Contact submissions and resumes contain personal information: restrict database access and establish retention limits. The included moderation queue is an operational starting point, not 24/7 monitoring.

Aveiq cannot guarantee a valuation, ranking, hiring outcome or employer conduct. Trust depends on accurate source attribution, freshness, candidate outcomes and strong employer relationships.

## References

- [Greenhouse Job Board API](https://developers.greenhouse.io/job-board.html)
- [Lever Postings API](https://github.com/Lever/postings-api)
- [Ashby Public Job Posting API](https://developers.ashbyhq.com/docs/public-job-posting-api)
