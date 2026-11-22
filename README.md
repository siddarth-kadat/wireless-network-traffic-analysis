# NetWatch: Wireless Network Traffic Analysis and Alerting System (W-NTASSOC)

A modular, engine-based cybersecurity platform for analyzing wireless network traffic logs, detecting suspicious patterns via deterministic rules, and alerting security administrators and SOC analysts in real time.

---

## Architecture & Engines

- **E1: Log Processing Engine**: Ingestion, validation, Scapy packet dissection (802.11 Management/Control/Data frames, IPv4/IPv6, TCP/UDP), normalization, and concurrent preprocessing.
- **E2: Suspicious Pattern Detection Engine**: Deterministic signature, sliding-window threshold, and statistical rule evaluation.
- **E3: Log and Alert Storage Engine**: Central database persistence gateway owning all atomic storage operations (SQLite WAL mode & PostgreSQL).
- **E4: Alert Generation Engine**: Context-rich security alert generation, sliding-window deduplication, and triage dispatch.
- **Coordination Layer**: End-to-end pipeline orchestrator and asynchronous event broker.
- **FastAPI REST API**: Asynchronous backend API with OpenAPI / Swagger documentation.
- **React SOC Dashboard**: Modern cybersecurity monitoring dashboard with collapsible navigation, real-time telemetry, and incident triage.

---

## Technology Stack

- **Backend**: Python 3.12+, FastAPI, Uvicorn, SQLAlchemy, SQLite / PostgreSQL, Scapy, Pandas, NumPy
- **Frontend**: React 18, Vite, Tailwind CSS, Lucide Icons, Plotly
- **Detection**: Deterministic Rule-Based (Signature, Threshold, Statistical Anomaly)
- **Testing**: Pytest (Backend) & Vitest (Frontend)

---

## Project Structure

```
wireless-network-traffic-analysis/
├── backend/                  # FastAPI application, engines, database, coordination, tests
│   ├── migrations/           # Alembic database migrations
│   ├── src/
│   │   ├── api/              # FastAPI route handlers
│   │   ├── common/           # Shared loggers, constants
│   │   ├── coordination/     # Engine coordinator & pub/sub broker
│   │   ├── database/         # Models, connection, session management, initialization
│   │   ├── engines/          # E1, E2, E3, E4 engine packages
│   │   └── security/         # Authentication, JWT, password hashing
│   └── tests/                # Unit and integration test suites
├── data/                     # Database storage and upload staging directories
├── frontend/                 # React single-page application (Vite + Tailwind)
│   ├── src/
│   │   ├── components/       # UI components (Navbar, Sidebar, DataTable, Modal)
│   │   ├── layouts/          # SOC master layout
│   │   ├── pages/            # Dashboard, UploadPCAP, TrafficLogs, Alerts, EngineStatus
│   │   └── services/         # API client services
└── PROJECT_GUIDE.md          # Comprehensive deep-dive architecture & functional guide
```

---

## How to Run the Project

### Prerequisites

Ensure you have installed:
- **Python 3.12+**
- **Node.js 18+ & npm**

---

### 1. Backend Setup & Startup

1. Open a terminal and navigate to the project root directory:
   ```powershell
   cd "wireless-network-traffic-analysis"
   ```

2. *(Optional)* Create and activate a Python virtual environment:
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

3. Install backend dependencies:
   ```powershell
   pip install -e backend
   ```
   *Or install directly via pip:*
   ```powershell
   pip install fastapi uvicorn scapy pandas numpy sqlalchemy pydantic pydantic-settings python-jose passlib bcrypt python-multipart python-dotenv pytest httpx
   ```

4. Initialize the database schema and seed default users and rules:
   ```powershell
   $env:PYTHONPATH="."
   python -c "from backend.src.database.initialization import init_database; init_database(); print('Database initialized successfully.')"
   ```

5. Start the FastAPI backend server:
   ```powershell
   $env:PYTHONPATH="."
   python -m uvicorn backend.src.api.main:app --host 0.0.0.0 --port 8000 --reload
   ```

- **Backend API URL**: `http://localhost:8000`
- **Interactive Swagger API Docs**: `http://localhost:8000/docs`
- **Health Check Endpoint**: `http://localhost:8000/api/health`

---

### 2. Frontend Setup & Startup

1. Open a **second terminal** and navigate to the `frontend` folder:
   ```powershell
   cd "wireless-network-traffic-analysis\frontend"
   ```

2. Install frontend dependencies:
   ```powershell
   npm install
   ```

3. Start the Vite development server:
   ```powershell
   npm run dev
   ```

- **Frontend Dashboard URL**: `http://localhost:5173`

---

### 3. Pre-Configured Login Credentials

Use either of the default seeded accounts to sign into the NetWatch dashboard:

| Role | Username | Password | Access Privileges |
| :--- | :--- | :--- | :--- |
| **Network Administrator** | `admin` | `admin123` | Full administrative access: Configuration, rule toggling, user management, engine status |
| **Security Analyst** | `analyst` | `analyst123` | Operational access: PCAP upload, traffic inspection, alert triage, reports |

---

### 4. Running the Automated Test Suites

#### Backend Tests (Pytest)
From the project root directory:
```powershell
$env:PYTHONPATH="."
pytest backend/tests/ -v
```

#### Frontend Tests (Vitest)
From the `frontend` directory:
```powershell
cd frontend
npm test -- --run
```

---

## Detailed Documentation

For a detailed functional specification of every function across E1, E2, E3, and E4, refer to:
**[PROJECT_GUIDE.md](PROJECT_GUIDE.md)**
