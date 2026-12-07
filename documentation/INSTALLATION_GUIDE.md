# Installation & Execution Guide — Zero Trust Network Access Platform

**Tested Platform Baseline:** macOS, Python `3.12.16`, PostgreSQL 15 (`127.0.0.1:5432`), Node.js / npm

---

## 1. Prerequisites

1. **Python 3.12** (3.11+ required by baseline; tested on `3.12.16`)
2. **PostgreSQL 15** running locally on `127.0.0.1:5432`
3. **Node.js (v20+ recommended)** and `npm`

---

## 2. Database Preparation (PostgreSQL 15)

Create the local database (without dropping any existing user data):
```bash
psql -U postgres -c "CREATE DATABASE zero_trust_db;"
```
*(Adjust `-U` to match your local PostgreSQL superuser or OS role.)*

---

## 3. Backend Setup (`backend/`)

1. **Create and activate virtual environment & install dependencies:**
   ```bash
   cd /path/to/zero-trust-platform
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r backend/requirements.txt
   ```
2. **Configure environment variables:**
   Copy [`backend/.env.example`](../backend/.env.example) to `backend/.env` and generate local random cryptographic keys (never commit `.env` to Git):
   ```bash
   cp backend/.env.example backend/.env
   python -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_urlsafe(48))"
   python -c "import secrets; print('PEP_INTERNAL_SECRET=' + secrets.token_urlsafe(48))"
   python -c "from cryptography.fernet import Fernet; print('MFA_ENCRYPTION_KEY=' + Fernet.generate_key().decode())"
   ```
   Update `POSTGRES_USER`, `POSTGRES_PASSWORD` (if required locally), and the three generated keys inside `backend/.env`.
3. **Run Alembic database migrations:**
   ```bash
   cd backend
   ../.venv/bin/alembic upgrade head
   ```
   Verify current head matches `0df23ca74649 (head)`:
   ```bash
   ../.venv/bin/alembic current
   ```
4. **Seed baseline roles, permissions, and policies (idempotent):**
   ```bash
   cd backend
   ../.venv/bin/python -c "
   from app.database import get_session_factory
   from app.identity.seed import seed_default_roles_and_permissions
   from app.policies.seed import seed_default_policies
   db = get_session_factory()()
   seed_default_roles_and_permissions(db)
   seed_default_policies(db)
   db.commit()
   db.close()
   "
   ```
5. *(Optional for Admin demo)* **Create an initial local ADMIN user cleanly:**
   *(Public `/api/v1/auth/register` always creates a `STUDENT` user; administrator bootstrapping requires direct DB/CLI setup using Argon2id hashing.)*
   ```bash
   cd backend
   ../.venv/bin/python -c "
   from sqlalchemy import select
   from app.database import get_session_factory
   from app.identity.models import RoleName, User
   from app.identity.seed import seed_default_roles_and_permissions
   from app.authentication.password import hash_password
   db = get_session_factory()()
   roles = seed_default_roles_and_permissions(db)
   if not db.scalar(select(User).where(User.username == 'ztna_admin')):
       db.add(User(
           username='ztna_admin',
           email='admin@ztna.local',
           password_hash=hash_password('ReplaceWithLocalDemoPassword!'),
           role_id=roles[RoleName.ADMIN].id,
           is_active=True,
       ))
       db.commit()
   db.close()
   "
   ```

---

## 4. Frontend Setup (`frontend/`)

1. **Install npm packages & configure environment:**
   ```bash
   cd /path/to/zero-trust-platform/frontend
   npm install
   cp .env.example .env
   ```
   Verify `frontend/.env` sets `VITE_API_BASE_URL=/api/v1` so requests route through Vite's local `/api` proxy (`frontend/vite.config.ts`) for `SameSite=Lax` cookies.

---

## 5. Running the Application Locally

Start two terminals from the project root:

**Terminal 1 — FastAPI Backend (`http://127.0.0.1:8000`)**
```bash
cd backend
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — React Vite Frontend (`http://127.0.0.1:5173`)**
```bash
cd frontend
npm run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173` in a browser (Swagger API explorer is available at `http://127.0.0.1:8000/docs`).

---

## 6. Running Verification Tests & Linters

**Backend checks:**
```bash
cd backend
../.venv/bin/ruff check app tests
../.venv/bin/pytest -v
```

**Frontend checks:**
```bash
cd frontend
npm run lint
npm run build
```

