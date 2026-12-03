# LayerGuard Backend Implementation Plan

## 1. Project findings

### Frontend architecture

- The frontend is a React 19 and TypeScript application built with TanStack Router/Start, TanStack Query, Tailwind CSS, Recharts and Vite.
- Routes are file-based under `src/routes/`:
  - `/` - security operations dashboard
  - `/traffic` - captured packet metadata
  - `/alerts` - security alert feed
  - `/detection` - four-module detection overview
  - `/detection/$module` - selected detection module
  - `/mitigation` - mitigation history and request workflow
  - `/experiments` - controlled experiment workflow
  - `/performance` - experiment performance comparison
- The sidebar advertises `/reports` and `/connection`, but no corresponding route files currently exist.
- Shared UI components are under `src/components/`; application data hooks and API services are under `src/hooks/` and `src/lib/`.

### API contract

The shared frontend contract is `src/lib/api/types.ts`.

Core response types are:

- `SystemStatus`
- `Metrics`
- `TrafficPacket[]`
- `SecurityAlert[]`
- `Device[]`
- `Detections`
- `Mitigation[]`
- `Experiment[]`
- `ExperimentResults`

The frontend already defines the following live API contract:

- `GET /api/status`
- `GET /api/metrics`
- `GET /api/traffic?limit=500`
- `GET /api/alerts`
- `GET /api/devices`
- `GET /api/detections`
- `PUT /api/detections/{module}/config`
- `GET /api/mitigations`
- `POST /api/mitigations`
- `DELETE /api/mitigations/{id}`
- `GET /api/experiments`
- `POST /api/experiments/start`
- `POST /api/experiments/stop`
- `GET /api/experiments/{id}/results`

The HTTP client accepts either raw JSON or an envelope shaped as `{ "data": ... }`. It normalizes HTTP and network failures into `ApiError`.

Key contract details:

- JSON field names are snake_case.
- Traffic uses string packet IDs, ISO timestamps, nullable IP addresses, VLANs and a normal/suspicious/malicious classification.
- Alerts use one of `mac_flooding`, `arp_spoofing`, `rogue_dhcp` or `stp_manipulation`; severities are critical/high/medium/low/info; statuses are open/acknowledged/mitigated/resolved/false_positive.
- Mitigation success is only valid in the frontend if `executed_by_backend=true`, `result="success"`, a confirmation timestamp exists and the status is `active` or `removed`.
- Detection configuration is returned together with each module and may be updated with `PUT`.

### Demo and Live modes

`src/lib/mode-context.tsx` owns mode selection and backend connection state.

- Demo Mode is the default and stores synthetic data in browser memory.
- Demo mitigations are explicitly never executed and return `status="not_executed"`.
- Live Mode uses `VITE_API_BASE_URL`, with an optional browser-local override.
- The status endpoint is polled every five seconds.
- Live data queries are blocked until the status probe succeeds.
- TanStack Query provides normal polling if WebSocket updates are unavailable.
- A WebSocket client is prepared for `/ws/live`, but the starter backend does not implement WebSocket updates.
- Live failures remain visible as offline/error states without replacing the UI.

### Existing starter backend

`backend/main.py` is currently a FastAPI response scaffold:

- `/api/status` returns a running backend with monitoring disabled.
- `/api/metrics`, `/api/traffic`, `/api/alerts`, `/api/devices` and detection data return empty or zero values.
- Mitigation creation records that no action was executed.
- Experiment endpoints return failed/not-started placeholder records.
- CORS currently allows only localhost/127.0.0.1 on port 5173.
- There is no database, Scapy capture, detection engine, service module or persistent storage.

`backend/requirements.txt` contains only FastAPI and Uvicorn.
`backend/README.md` documents the starter rather than a full implementation.

The existing `backend/.venv` was created with Python 3.14. A separate Python 3.11 environment will be created for the project if 3.11 is available; otherwise the implementation will document and test against the nearest compatible 64-bit Windows interpreter.

## 2. Backend components to implement

### Configuration and database

Create:

- `backend/config.py` - environment settings and default thresholds.
- `backend/database.py` - SQLAlchemy engine, sessions and schema initialization.
- `backend/models.py` - traffic, devices, alerts, detection events, mitigation history, experiments and application configuration records.
- `backend/schemas.py` - Pydantic request/response models matching frontend field names.
- SQLite persistence, using a default database file under `backend/data/`.
- Configuration records for persisted detector thresholds and approved DHCP servers.

### Packet capture

Create `backend/packet_capture.py`:

- enumerate Scapy/Npcap interfaces on Windows
- validate and select a capture interface
- support start/stop operations
- run capture in a background thread or async task
- collect only source/destination MAC, source/destination IP, protocol, frame size, VLAN and timestamp
- never collect application payloads
- surface permission, missing-Npcap and unavailable-interface errors without crashing

Add interface enumeration to the status contract or a small start request/endpoint if needed, while keeping the existing response fields exact.

### Detection engine

Create `backend/detection.py`:

- MAC-flooding sliding-window unique-MAC count
- IP-to-MAC mapping conflict detection for ARP replies
- Rogue-DHCP OFFER/ACK detection using approved server IP/MAC configuration
- STP BPDU parsing and root/change analysis where BPDU metadata is visible

Detections must generate persisted alerts, detection events and evidence records.
Alert de-duplication and cooldown rules must prevent repeated packets from creating unlimited duplicate alerts.

`backend/traffic_analyzer.py` will classify protocol metadata and aggregate packet timeline, severity event timeline and attack distribution values.

### Services

Create:

- `services/traffic_service.py`
- `services/alert_service.py`
- `services/device_service.py`
- `services/metrics_service.py`

These modules isolate database reads and response assembly from FastAPI routes.

### Mitigation

Create `backend/mitigation.py`:

- validate all requests
- default to simulation-only behavior
- create pending/requested history for every request
- never execute firewall or switch commands automatically
- execute an optional reversible command only from an explicit test environment flag and an operator confirmation
- record success/failure and `executed_by_backend=false` unless an action truly ran
- provide removal records and history

### API

Replace the starter response in `backend/main.py` with FastAPI routes matching the contract and a WebSocket-compatible update hook if practical.
Add startup/shutdown lifecycle management for database initialization and capture cleanup.
Configure CORS for Vite port 5173 and 8080 plus environment-configurable origins.

## 3. Frontend integration plan

No frontend UI redesign is required in the backend stage.

The frontend integration stage will:

1. Verify `src/lib/api/live-api.ts` and `src/lib/api/http.ts` against the FastAPI response shapes.
2. Add `VITE_API_BASE_URL=http://127.0.0.1:8000` to `.env.example`.
3. Keep `src/lib/demo/demo-api.ts` and the Demo Mode source unchanged.
4. Add start/stop capture controls only if a route/connection UI is found or added; do not alter the existing dashboard layout.
5. Ensure status, metrics, traffic, alert, device and detection polling works with real data.
6. Keep all existing loading/offline behavior and mitigation confirmation safeguards.
7. Implement WebSocket events only if reliable; polling already covers the full contract.

## 4. Testing plan

Create backend tests using an isolated temporary SQLite database and synthetic Scapy/Ethernet fixtures:

- all REST endpoints
- database CRUD and restart persistence
- MAC-flooding detection
- ARP mapping conflict detection
- rogue-DHCP detection
- STP/BPDU fixture handling
- mitigation request, remove and simulation behavior
- status and capture error handling

Frontend tests will remain focused on API integration and Live/Demo source selection, with no UI redesign.

## 5. Windows execution and limitations

Startup scripts will cover virtual environment setup and server launch:

- `start_backend.bat`
- `start_frontend.bat`
- `start_layerguard.bat`
- `.env.example`
- `.gitignore` additions for `.venv`, SQLite data and environment files

The implementation will clearly document:

- Npcap installation and Administrator privileges may be needed.
- An ordinary Windows adapter is not guaranteed to expose switch traffic, VLANs or BPDUs.
- SPAN/mirror ports and managed switches are required for visibility into many switch-side attacks.
- MAC flooding, DHCP and ARP behavior may differ depending on switch forwarding, VLAN placement and NIC driver visibility.
- STP BPDU visibility is highly environment-dependent.
- Synthetic detection tests prove detector logic, not successful real network intrusion capture.
- Default mitigation behavior is simulation-only; no switch or firewall action runs automatically.

## 6. Implementation sequence

1. Create Python configuration, SQLAlchemy models and Pydantic contracts.
2. Replace the scaffold with modular database-backed API routes.
3. Implement packet capture and metadata storage.
4. Implement and unit-test all four detectors.
5. Implement metrics, device, traffic and alert services.
6. Implement safe mitigation and experiment persistence.
7. Install dependencies and run backend tests.
8. Start Uvicorn and verify endpoints with HTTP and browser calls.
9. Integrate the frontend environment/configuration and run frontend tests/build.
10. Perform end-to-end Live and Demo validation and report confirmed limitations.

## 7. Approval checkpoint

This plan inspects the frontend and identifies the missing backend components without changing frontend code or implementing the backend yet.
Implementation should begin only after approval.
