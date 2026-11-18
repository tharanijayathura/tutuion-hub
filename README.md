# TuitionHub

Tuition class management system. Four roles
(admin, teacher, student, parent), one folder: **React + Vite** frontend and
**Node + Express + PostgreSQL** backend.

> The free deployment option is suitable for a class demonstration only. Do not
> use real student data or production workloads on free hosting.

## Features

| Role | What they can do |
|---|---|
| Admin | Approve/suspend users, create classes, enrol students, link parents to students, generate monthly fees, record payments, view audit log and summary |
| Teacher | Mark attendance, upload notes/papers, enter and edit marks for their classes |
| Student | View own classes, attendance %, marks, fees and receipts, download materials |
| Parent | Same as student, for each linked child |

## Run it

Requires Node 18+ (tested on Node 22) and PostgreSQL 14+.

```bash
npm install
npm run seed      # creates demo data in PostgreSQL
npm run dev       # API on :4000, web app on http://localhost:5173
```

Set `DATABASE_URL` before running the server. PowerShell example:

```powershell
$env:DATABASE_URL = "postgresql://postgres:password@localhost:5432/tuitionhub"
$env:JWT_SECRET = "replace-with-a-long-random-secret"
$env:FIELD_ENCRYPTION_KEY = "replace-with-another-long-random-secret"
```

Alternatively, copy `.env.example` to `.env`, replace the placeholder values,
and run the commands normally. The real `.env` file is ignored by Git and
must never be committed.

Production-style (one server, serves the built React app):

```bash
npm start         # builds the client, then serves everything on http://localhost:4000
```

Demo logins (created by `npm run seed`):

| Role | Email | Password |
|---|---|---|
| Admin | admin@tuitionhub.lk | Admin@123 |
| Teacher | perera@tuitionhub.lk | Teacher@123 |
| Student | kavindu@student.lk | Student@123 |
| Parent | parent1@parent.lk | Parent@123 |

`npm run seed` wipes the database each time. A pending teacher
(fernando@tuitionhub.lk) is included to demo the approval workflow.

## Free deployment

The included `render.yaml` deploys the Node/Express app as a free Render web
service. Render does not provide the database in this blueprint, so create a
free PostgreSQL database at Neon (or another PostgreSQL provider) and copy its
connection string into Render's `DATABASE_URL` environment variable.

1. Create a free PostgreSQL project at [Neon](https://neon.tech/).
2. In Render, choose **New → Blueprint** and select this GitHub repository.
3. Confirm the service plan is **Free**.
4. Set `DATABASE_URL` to Neon's pooled PostgreSQL connection string.
5. Deploy, then run the seed command once from a local machine using the same
   `DATABASE_URL` if demo data is needed:

   ```bash
   npm run seed
   ```

Free Render services sleep after inactivity and the first request can be slow.
The free service has ephemeral local storage, so uploaded lecture files can be
lost when the service restarts or redeploys. PostgreSQL records remain in Neon.
For persistent uploads, use object storage or a paid persistent disk.

## Project layout

```
server/src/
  index.js            Express app, route mounting, static client
  config.js, db.js    Settings and PostgreSQL schema
  seed.js             Demo data
  routes/             auth, admin, teacher, portal (student/parent)
  middleware/         authentication, validation and security middleware
  utils/fieldCrypto.js
client/src/
  App.jsx, api.js     App shell, fetch wrapper
  pages/              Auth, Admin, Teacher, Portal
```

## Security

- Passwords are hashed with bcrypt and sessions use JWTs in httpOnly cookies.
- Route-level role guards protect each route group.
- Parameterised SQL is used throughout the server.
- Teacher accounts require administrator approval.
- Audit records are created for important account and management actions.

## Handy facts

- Database: PostgreSQL, configured with `DATABASE_URL`. Uploads: local filesystem
  storage; use object storage for persistent production deployment.
- Config via environment: `PORT`, `DATABASE_URL`, `JWT_SECRET`.
- Fees are generated per month for every enrolment, then marked paid by the admin (cash or online); each payment gets a receipt number.
