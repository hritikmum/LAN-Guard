# LayerGuard Python Backend

FastAPI, SQLAlchemy, SQLite and Scapy backend for the existing LayerGuard React frontend.

## Windows setup

Open PowerShell in the project root:

```powershell
py -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8001
```

If PowerShell blocks activation, run this once in the same terminal, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
backend\.venv\Scripts\Activate.ps1
```

Open `http://127.0.0.1:8001/` and `http://127.0.0.1:8001/docs`.

## Connect the frontend

In the root of the React project (same level as `package.json`), create `.env.local`:

```env
VITE_API_BASE_URL=http://127.0.0.1:8001
```

Stop and restart the Vite server after changing `.env.local`:

```powershell
npm run dev
```

In the app, select Live mode and use `http://127.0.0.1:8001` as the API URL if the Connection page asks for it.

## Use with a Vercel-hosted dashboard

Deploy only the React/TanStack dashboard to Vercel. Keep this Python backend on an always-on host
with access to the isolated test network and the required packet-capture interface. A Vercel
serverless function cannot provide this continuous Scapy capture process.

In Vercel project settings, set `VITE_API_BASE_URL` to the backend's HTTPS API base URL, then
redeploy. On the backend host, set `LAYERGUARD_CORS_ORIGINS` to a comma-separated list of exact
allowed browser origins, for example:

```env
LAYERGUARD_CORS_ORIGINS=https://your-project.vercel.app,https://security.example.com
```

Only add origins you control. The current API has no authentication; CORS is not access control.
Do not expose it directly to the public internet. Put it behind an authenticated VPN or reverse
proxy before making it reachable from the Vercel-hosted browser app.

## Important limitations

- Packet capture requires Scapy and Npcap plus interface/permission access.
- Ordinary Windows adapters do not necessarily expose switch BPDUs or mirrored VLAN traffic.
- No firewall or switch mitigation is executed unless an explicit reversible test mode is enabled.
