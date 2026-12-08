# Sentinel — Guacamole + VMware VNC Setup & Fast Headless Dynamic Analysis Guide

This guide explains **everything required** to run Sentinel's Windows analysis VM **headless** (`nogui`), speed up snapshot restore / sample staging / cleanup, and view & interact with the live VM desktop inside the Sentinel browser UI through **Apache Guacamole (`guacd`) + VMware Workstation VNC**.

---

## 1. Architecture & Where Everything Is Installed

Sentinel uses the lightweight **custom Guacamole gateway architecture** — no Tomcat server, no Guacamole PostgreSQL/MySQL database, and no guest-to-host network route is needed:

```text
Browser (React + guacamole-common-js)
   │  WSS (/api/analyses/{id}/vnc/tunnel, authenticated by Sentinel session cookie)
   ▼
FastAPI Backend (backend/app/engines/dynamic/guacamole.py)
   │  TCP 127.0.0.1:4822 (Guacamole protocol; VNC password stays on backend)
   ▼
guacd container (docker-compose.guacamole.yml, port 127.0.0.1:4822)
   │  VNC / RFB (host.docker.internal:5900)
   ▼
VMware Workstation headless VM (vmware-vmx process, nogui, RemoteDisplay.vnc)
```

| Component | Where it is installed | Role |
|---|---|---|
| **VMware Workstation Pro + `vmrun.exe`** | **Windows Host** (e.g. `C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe`) | Runs the Windows VM headless (`nogui`), restores snapshots, copies samples via VMware Tools, and serves the built-in VNC display (`RemoteDisplay.vnc`). |
| **Windows 10/11 Guest + VMware Tools** | **Inside the Windows VM** (`.vmx` + clean snapshot) | Isolated execution guest on a **Host-only** network adapter. VMware Tools enables `vmrun` sample transfer without shared folders. |
| **Docker Desktop + `guacamole/guacd:1.5.5`** | **Windows Host (Docker)** via [docker-compose.guacamole.yml](docker-compose.guacamole.yml) | Translates VMware's VNC/RFB stream into the Guacamole protocol on `127.0.0.1:4822`. |
| **FastAPI Backend (`guacamole.py`)** | **Windows Host** (`backend/`) | Authenticates the user, verifies ownership & active inspection window, injects VNC credentials server-side, disables clipboard, and closes the tunnel immediately when inspection ends. |
| **React Frontend (`guacamole-common-js`)** | **Browser** (`frontend/`) | Renders the live VM desktop inside `SandboxScreen` during the inspection window with scoped keyboard/mouse capture, Fullscreen, and `Ctrl+Alt+Del`. |

---

## 2. Step 1 — Prepare the Windows VM & Enable VMware VNC

### 2.1 Guest & Network Isolation (One-Time)

1. Open **VMware Workstation Pro** and create/select your Windows analysis VM.
2. **Power on** the VM and install **VMware Tools** (`VM -> Install VMware Tools`). Reboot the guest and confirm VMware Tools runs automatically.
3. Create a dedicated **low-privilege local Windows account** inside the guest (for example, `analyst`) and log into it at least once so `C:\Users\analyst\Desktop` exists.
   - Do **not** store personal accounts, host credentials, or sensitive files in the VM.
4. Open **VM Settings -> Network Adapter** and set it to **Host-only** (or an isolated custom VMnet, **never** NAT or Bridged).
   - Sentinel refuses to run if any enabled adapter in the `.vmx` is `nat`, `bridged`, `VMnet0`, or `VMnet8`.
5. In **VM Settings -> Options**, disable **Shared Folders**, **Guest Isolation drag-and-drop / copy-paste**, and **USB** if not needed.
6. **Power off** the VM completely before editing its `.vmx` file (VMware overwrites `.vmx` changes if edited while running).

### 2.2 Enable VMware Built-In VNC in the `.vmx` File

Open your VM's `.vmx` file (for example `D:\VMs\win10\win10.vmx`) in a text editor and add/update these exact lines at the bottom:

```ini
RemoteDisplay.vnc.enabled = "TRUE"
RemoteDisplay.vnc.port = "5900"
RemoteDisplay.vnc.password = "s3nt1n3l"
```

> **Important VNC password limit (8 characters max):**
> Standard RFB/VNC authentication used by VMware Workstation and `guacd` **truncates passwords at 8 characters**. Use an 8-character password (e.g. `s3nt1n3l`) and put the **exact same value** in `GUAC_VNC_PASSWORD` inside `backend/.env`.

> **Binding IP (`RemoteDisplay.vnc.ip`) when using Docker Desktop on Windows:**
> - By default, VMware listens on `0.0.0.0:5900` (all local interfaces) if `RemoteDisplay.vnc.ip` is omitted, which allows Docker's `host.docker.internal:5900` to reach it.
> - **Do NOT leave port `5900` exposed to your LAN/Wi-Fi!** Add a Windows Firewall rule blocking inbound `5900` from remote IPs (keep only localhost + Docker/WSL subnet), or bind `RemoteDisplay.vnc.ip` to your Docker/vEthernet host IP if needed.
> - If you run `guacd` natively on the same OS (without Docker), you can safely set `RemoteDisplay.vnc.ip = "127.0.0.1"` and `GUAC_VNC_HOST=127.0.0.1`.

### 2.3 Take a Clean Snapshot (Fast Warm Snapshot vs Cold Snapshot)

Every dynamic run starts by calling `vmrun revertToSnapshot`. You have two options:

| Snapshot type | Preparation | Startup speed per run | Trade-off |
|---|---|---|---|
| **Live (warm) clean snapshot** *(Recommended for speed)* | Ensure adapter is **Host-only** and VNC `.vmx` lines are saved. Boot the VM, log into the `analyst` desktop, wait until VMware Tools is running and CPU is idle, then take a snapshot (e.g. `clean-ready`). | **~5–10 seconds** (skips Windows boot & Tools startup completely; `ensure_started` sees VM already running). | Snapshot file is larger (includes VM RAM state). **Only take a live snapshot after verifying the network adapter is Host-only**, because restoring it resumes the VM with its NIC already attached before Sentinel's post-revert check runs (if unsafe, Sentinel immediately hard-stops it). |
| **Powered-off (cold) clean snapshot** | Verify Host-only + VNC `.vmx`, power the VM completely **off**, then take a snapshot (e.g. `clean-base`). | **~45–120 seconds** (full Windows cold boot + VMware Tools startup every run). | Smallest snapshot; network check runs while VM is still powered off. |

---

## 3. Step 2 — Start `guacd` with Docker Compose

From the repository root:

```powershell
docker-compose -f docker-compose.guacamole.yml up -d
```

Verify the container is healthy and listening on loopback port `4822`:

```powershell
docker-compose -f docker-compose.guacamole.yml ps
Test-NetConnection 127.0.0.1 -Port 4822
```

### Verify Docker-to-VMware VNC Connectivity (Windows)

Once a VM is running (or while testing VNC manually), verify that the `guacd` container can reach port `5900` on the Windows host:

```powershell
# On Windows host — confirm VMware VNC is listening on 5900:
netstat -ano | Select-String ":5900"

# From inside the guacd container — confirm host.docker.internal:5900 is reachable:
docker exec sentinel-guacd sh -c "timeout 2 nc -zv host.docker.internal 5900"
```

If `netstat` shows `127.0.0.1:5900` or `0.0.0.0:5900` listening on the host, **but** `nc -zv host.docker.internal 5900` times out from Docker:
1. **Windows Defender Firewall** is blocking port `5900` from the WSL2/Docker virtual switch. Allow TCP `5900` ONLY from local/WSL subnets (PowerShell as Administrator):
   ```powershell
   New-NetFirewallRule -DisplayName "Sentinel VMware VNC (Docker WSL only)" `
     -Direction Inbound -Protocol TCP -LocalPort 5900 `
     -RemoteAddress 127.0.0.1,172.16.0.0/12,192.168.0.0/16 `
     -Action Allow
   ```
   *(Tighten `-RemoteAddress` to your specific `vEthernet (WSL)` subnet if desired, and ensure public/guest profiles block `5900`.)*
2. If you set `RemoteDisplay.vnc.ip = "127.0.0.1"` in `.vmx` and Docker Desktop (WSL2) cannot reach `127.0.0.1` via `host.docker.internal`, remove `RemoteDisplay.vnc.ip` (or set it to the host's WSL gateway IP) and keep the firewall rule scoped strictly to local/Docker subnets.

---

## 4. Step 3 — Configure `backend/.env` (Guacamole + Dynamic Speedups)

Copy `backend/.env.example` to `backend/.env` if you haven't already:

```powershell
cd backend
copy .env.example .env
```

Set the **VMware + Speedup + Guacamole** variables in `backend/.env`:

```ini
# --- CORS (allow Vite dev origin for HTTP + WebSocket) ---
APP_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173

# --- Dynamic Profiles ---
# Enable windows-manual too if you want the profile selector on New Analysis
DYNAMIC_ENABLED_PROFILES=windows-auto,windows-manual

# --- VMware Dynamic Analysis + Speedups ---
VMWARE_VMRUN_PATH=C:/Program Files (x86)/VMware/VMware Workstation/vmrun.exe
VMWARE_WIN_VMX_PATH=D:/VMs/win10/win10.vmx
VMWARE_WIN_SNAPSHOT=clean-ready
VMWARE_GUEST_USER=analyst
VMWARE_GUEST_PASSWORD=your-guest-password
VMWARE_GUEST_SAMPLE_DIR=

# Speedup settings:
VMWARE_START_MODE=nogui                 # Headless VM (no desktop window on host; viewed via Guacamole)
VMWARE_TOOLS_POLL_SECONDS=1             # Poll VMware Tools every 1s instead of 3s
VMWARE_COPY_RETRY_SECONDS=2             # Retry guest copy every 2s instead of 5s
VMWARE_CLEANUP_STOP_MODE=hard           # Instant power-off after sample deletion (safe because next run reverts snapshot)
VMWARE_INSPECTION_SECONDS=600           # Inspection window duration in seconds (default 10 min)

# --- Guacamole VNC Console ---
GUAC_ENABLED=true
GUAC_GUACD_HOST=127.0.0.1
GUAC_GUACD_PORT=4822
GUAC_VNC_HOST=host.docker.internal      # Use 127.0.0.1 if guacd runs natively outside Docker
GUAC_VNC_PORT=5900                      # Must match RemoteDisplay.vnc.port in .vmx
GUAC_VNC_PASSWORD=s3nt1n3l              # Must match RemoteDisplay.vnc.password in .vmx (max 8 chars)
GUAC_DISABLE_CLIPBOARD=true             # Keeps clipboard isolated between browser and guest
GUAC_READ_ONLY=false                    # Interactive mouse/keyboard enabled
GUAC_CONNECT_TIMEOUT_SECONDS=10
```

### How the Dynamic Setup Speedups Work

1. **Live (warm) snapshot (`VMWARE_WIN_SNAPSHOT`)**: `DynamicEngine` checks `_is_running()` right after `revertToSnapshot`. When the snapshot was taken with the VM booted & idle on a Host-only network, `vmrun start` is skipped (`already_running`), saving **45–110 seconds** per run.
2. **Headless VM (`VMWARE_START_MODE=nogui`)**: Runs `vmrun start ... nogui` so VMware Workstation doesn't open a host GUI window, while `vmware-vmx` still serves VNC for Guacamole.
3. **1-second polling (`VMWARE_TOOLS_POLL_SECONDS=1`)**: Detects VMware Tools readiness and VM stop transitions 3x faster than the previous 3-second polling loop.
4. **Hard cleanup power-off (`VMWARE_CLEANUP_STOP_MODE=hard`)**: After `remove_sample_from_guest` deletes and verifies the staged sample is gone (and optional telemetry is exported), powers the VM off immediately (`vmrun stop ... hard`) instead of waiting 15–40 seconds for Windows graceful shutdown — safe because every subsequent run starts by reverting to the clean snapshot.
5. **Security checks stay intact**: Network isolation verification (`.vmx` adapter check) and guest-side SHA-256 read-back verification are **never skipped**.

---

## 5. Step 4 — Install & Run Backend and Frontend

### Backend

```powershell
# From repo root
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt

cd backend
uvicorn app.main:create_app --factory --reload --host 127.0.0.1 --port 8000
```

Check the startup logs in the terminal. You should see `[OK]` for every VMware and Guacamole check:

```text
INFO app.engines.registry dynamic analysis requirements check
  [OK] vmrun           required for dynamic  ready
  [OK] windows_vm      required for dynamic  ready
  [OK] clean_snapshot  required for dynamic  ready
  [OK] guest_login     required for dynamic  ready
  [OK] vm_network      required for dynamic  ready
INFO app.engines.registry guacamole VNC console check
  [OK] guacd              optional for live console    ready
  [OK] guac_vnc_host      required when GUAC_ENABLED   ready
  [OK] guac_vnc_password  required when GUAC_ENABLED   ready
  [OK] vm_vnc_vmx         required when GUAC_ENABLED   ready
```

### Frontend

```powershell
cd frontend
copy .env.example .env
npm install
npm run dev
```

Open `http://127.0.0.1:5173`, sign in, go to **New Analysis -> Dynamic**, upload a **harmless** test PE executable (for example a benign signed utility or `tests/fixtures/benign_t32.exe`), and watch:
1. Snapshot restore -> network check -> headless VM boot/resume -> sample copy & SHA-256 verification.
2. As soon as `inspection_window` opens, the live **Guacamole VNC console** appears directly on the analysis page (`Sandbox · windows guest (VNC)` with status `LIVE`).
3. Click inside the screen to type/click in the headless Windows VM.
4. Click **Stop inspection and clean up now** (or let the timer expire) — the VNC tunnel is revoked immediately, the staged sample is deleted, and the VM powers off.

---

## 6. Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| Startup log shows `[MISSING] guacd` | `guacd` container is not running. Run `docker-compose -f docker-compose.guacamole.yml up -d`. |
| Startup log shows `[MISSING] vm_vnc_vmx` | Your `.vmx` is missing `RemoteDisplay.vnc.enabled = "TRUE"` or `RemoteDisplay.vnc.port` doesn't match `GUAC_VNC_PORT`. Power off the VM, edit `.vmx`, and retake your snapshot if needed. |
| Browser shows `VNC connection failed` / `guacd VNC connect failed` | 1) Confirm `GUAC_VNC_PASSWORD` matches `RemoteDisplay.vnc.password` and is `<= 8` chars. 2) Check `docker exec sentinel-guacd sh -c "timeout 2 nc -zv host.docker.internal 5900"` (Windows Firewall may be blocking port `5900` from WSL2). |
| `WS` handshake fails with 403/disconnect in browser dev console | Ensure `APP_CORS_ORIGINS` in `backend/.env` includes `http://127.0.0.1:5173` (or open the exact URL listed there), and ensure `frontend/vite.config.js` has `ws: true` under `/api`. |
| Live snapshot still takes long or fails `network_not_isolated` | Your `.vmx` inside the snapshot had NAT/Bridged enabled. Switch the adapter to Host-only, save, power on, and retake the clean snapshot. |
| `VNC` screen shows black or old resolution | Click **Reconnect** in the VNC toolbar or resize the browser window; `Ctrl+Alt+Del` is also available in the toolbar. |
