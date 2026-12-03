# Layerguard Network Sentinel

Build a professional full-stack frontend for an academic M.Tech project titled:



"Design, Implementation and Performance Analysis of a Layer 2 Attack Detection and Mitigation Framework for Enterprise Networks."



The application name is "LayerGuard – LAN Security Monitoring System".



IMPORTANT:

This is an academic cybersecurity project. The frontend must be designed to connect to a real Python backend that captures network packets, detects Layer 2 security anomalies, stores events and performs mitigation in an isolated test environment.



Do not present fake monitoring as real monitoring. Create a clearly labelled Demo Mode for sample data and a Live Mode that displays backend connection status.



TECHNOLOGY:



- React

- TypeScript

- Tailwind CSS

- Modern responsive UI

- Recharts for charts

- API-ready architecture

- REST API integration

- Dark professional SOC/network-security theme



DESIGN:

Create a professional cybersecurity monitoring dashboard similar to enterprise SOC platforms.

Use dark navy backgrounds, subtle borders, clear severity colours, professional charts and readable typography.

Avoid excessive animations and unnecessary decorative elements.



PAGES:



1. DASHBOARD OVERVIEW

   Display:



- Monitoring status

- Backend connection status

- Network interface

- Packets captured

- Packets per second

- Total detected alerts

- Critical alerts

- High alerts

- Active mitigations

- Detected devices

- Traffic timeline chart

- Security events chart

- Attack distribution chart

- Recent alerts table



2. LIVE NETWORK TRAFFIC

   Create a live traffic table with:



- Timestamp

- Source MAC

- Destination MAC

- Source IP

- Destination IP

- Protocol

- Packet size

- VLAN

- Classification



Provide search, sorting, filtering and pagination.



3. ATTACK DETECTION MODULES



Create four separate monitoring modules:



A. MAC ADDRESS FLOODING DETECTION

Monitor unique source MAC addresses over a configurable time window.

Show threshold, current count, detection events, severity and status.



B. ARP SPOOFING DETECTION

Monitor IP-to-MAC mappings.

Show conflicting IP-MAC mappings, gateway mapping changes, suspicious ARP events and evidence.



C. ROGUE DHCP SERVER DETECTION

Monitor DHCP messages.

Display authorized DHCP servers, detected unauthorized servers, source MAC addresses and DHCP events.



D. STP MANIPULATION DETECTION

Monitor available BPDU/STP information.

Display unexpected bridge information, suspicious BPDU events and root bridge changes when available.



Each module must have:



- Detection status

- Configuration

- Threshold settings

- Alert history

- Event details

- Detection evidence

- Detection timestamp



4. SECURITY ALERTS

   Create a table containing:



- Event ID

- Timestamp

- Attack type

- Source IP

- Source MAC

- Severity

- Detection reason

- Status



Provide a detailed alert drawer/modal showing detection evidence.



5. MITIGATION CENTER

   Create a mitigation management interface.

   Display:



- Suspicious source IP/MAC

- Attack type

- Detection evidence

- Mitigation status

- Mitigation timestamp

- Action performed

- Success/failure result



Include buttons for:



- Initiate mitigation

- Remove mitigation

- View mitigation history



Do not fake successful mitigation. Backend confirmation must determine the result.



6. EXPERIMENT LAB

   Create a controlled academic testing interface.



Allow the researcher to:



- Select an experiment

- Select baseline testing

- Select attack-condition testing

- Select mitigation testing

- Start an experiment

- Stop an experiment

- View experiment progress

- View captured events



Experiment categories:



- MAC flooding

- ARP spoofing

- Rogue DHCP

- STP manipulation



Clearly display that experiments are permitted only in the isolated test network.



7. PERFORMANCE ANALYSIS

   Create comparison charts for:



- Baseline

- Attack condition

- Mitigation enabled



Metrics:



- Detection time

- RTT

- Packet loss

- Connectivity

- Detection rate

- False positive count

- Mitigation response time



Allow comparison between experiments.



8. REPORTS

   Create a research report page with:



- Experiment details

- Start/end time

- Attack category

- Number of events

- Detection results

- Mitigation results

- Performance metrics



Include CSV export functionality and report export interface.



BACKEND INTEGRATION:



Use an API service layer and environment variable:



VITE_API_BASE_URL



Create API functions for:



- GET /api/status

- GET /api/metrics

- GET /api/traffic

- GET /api/alerts

- GET /api/devices

- GET /api/detections

- GET /api/mitigations

- POST /api/mitigations

- DELETE /api/mitigations/{id}

- GET /api/experiments

- POST /api/experiments/start

- POST /api/experiments/stop

- GET /api/experiments/{id}/results



Use WebSocket support for live updates if available, otherwise implement polling.



DEMO MODE:

Provide realistic sample data so the UI can be previewed without the backend.

Clearly label all sample data as DEMO DATA.



LIVE MODE:

Attempt to connect to the backend.

If the backend is unavailable, display "Backend Offline" and do not claim that live packet capture or mitigation is active.



Create a complete navigation sidebar, responsive layout, all pages, realistic interactions, reusable components, API service files and a clean maintainable project structure.



Prioritize functionality, academic presentation quality and backend integration readiness.

This project was built with [Lovable](https://lovable.dev).

**Live app**: https://layerguard-network-sentinel.lovable.app

## Build with Lovable

Continue developing this project in the [Lovable editor](https://lovable.dev/projects/d58785fa-4efd-44aa-864d-3eb79b0ab2e2).

- **Ship faster**: describe what you want to build and Lovable handles the code.
- **Stay in sync**: every change made in Lovable is committed straight to this repository.
- **Full ownership**: this code is yours. Push to `main` on GitHub and your changes sync back into Lovable, ready for your next prompt.

## Development

Prefer working locally? You need Node.js and npm — [install with nvm](https://github.com/nvm-sh/nvm#installing-and-updating).

```sh
git clone <this-repository-url>
cd <repository-name>
npm i
npm run dev
```

## Deploy the dashboard to Vercel

Import this repository into Vercel with the repository root as the project root. The existing
`npm run build` script and Vercel Nitro preset produce the server output for Vercel; no
`vercel.json` is required.

Set this environment variable in the Vercel project settings for Production (and Preview if
needed):

```env
VITE_API_BASE_URL=https://your-backend.example.com
```

This value is included in the frontend bundle, so it must be a public API base URL, not a secret.
After setting or changing it, redeploy the frontend. The dashboard starts in Demo mode; switch to
Live mode after deployment to probe the configured API.

The Python API is **not** hosted by this Vercel deployment. It uses Scapy packet capture and a
persistent process tied to a real network interface, so run it on an always-on machine in the
isolated test network. For Live mode, that API must be reachable from the user's browser over
HTTPS (for example through an authenticated VPN or reverse proxy). Configure the backend's
`LAYERGUARD_CORS_ORIGINS` with the exact Vercel production/custom-domain origins; details and
security limitations are in [backend/README.md](./backend/README.md). Do not expose the current
unauthenticated API directly to the public internet.
