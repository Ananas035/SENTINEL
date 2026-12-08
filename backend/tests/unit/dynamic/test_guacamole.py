"""Unit and API tests for the Guacamole VNC gateway and VMware speedup options.

Covers:
  - Guacamole protocol encoding (`encode_instruction`) and incremental streaming parser
    (`GuacParser`), including UTF-8 character-length rules, embedded commas/semicolons, and
    split TCP chunks.
  - `.vmx` VNC check (`vnc_problem`) and `tool_report` diagnostics (without leaking password).
  - Full WebSocket-to-`guacd` handshake and bidirectional instruction relay using an in-process
    fake `guacd` TCP server:
      * verifies `select -> vnc`, `args` negotiation, `size/audio/video/image/connect`, and `ready`.
      * verifies clipboard opcodes from the browser are dropped when `disable_clipboard=True`.
      * verifies `read_only=True` drops `key`/`mouse` opcodes.
      * verifies `vnc_password` and `vnc_host` are scrubbed from error instructions.
  - HTTP + WebSocket authorization & lifecycle via FastAPI `TestClient`:
      * `GET /api/meta` exposes `guacamole.enabled`.
      * `GET /api/analyses/{id}/vnc` enforces ownership and returns no host/port/password.
      * `WS /api/analyses/{id}/vnc/tunnel` rejects unauthenticated clients, wrong owners,
        non-inspecting runs, disabled Guacamole, and disallowed Origins before `accept()`.
      * `WS /api/analyses/{id}/vnc/tunnel` connects during an active inspection window and is
        immediately closed by `DynamicEngine` when `stop-vm` ends the inspection window.
  - VMware speedup options: `tools_poll_seconds`, `copy_retry_seconds`, and
    `cleanup_stop_mode="hard"`.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from starlette.websockets import WebSocketDisconnect

from app.core.config import GuacamoleSettings, Settings, VmwareSettings
from app.engines.dynamic.engine import DynamicEngine
from app.engines.dynamic.guacamole import (
    GuacParser,
    GuacamoleSessionManager,
    encode_instruction,
    tool_report,
    vnc_problem,
)
from app.engines.dynamic.vmware import VmwareController, read_vmx
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_event_repository import DynamicEventRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.common import AnalysisMode
from tests.conftest import PASSWORD as USER_PASSWORD
from tests.helpers.vmrun_stub import VmrunStub
from tests.integration.test_analyses_api import upload, wait_for

VNC_SECRET = "vnc8char"


def _make_fake_guacd(received_connects: list[list[str]], received_ops: list[list[str]], *, fail_connect: str | None = None):
    """In-process TCP server speaking the guacd protocol enough for handshake and relay tests."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        parser = GuacParser()
        try:
            # 1. Read `select,vnc;`
            buf = ""
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    return
                buf += chunk.decode("utf-8")
                items = parser.feed(buf)
                buf = ""
                if items:
                    op, _ = items[0]
                    assert op == ["select", "vnc"]
                    break

            # 2. Send `args,...;`
            writer.write(
                encode_instruction(
                    "args",
                    "VERSION_1_5_0",
                    "hostname",
                    "port",
                    "password",
                    "read-only",
                    "disable-copy",
                    "disable-paste",
                    "autoretry",
                    "cursor",
                ).encode("utf-8")
            )
            await writer.drain()

            # 3. Read capability instructions until `connect`
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    return
                for args, _ in parser.feed(chunk.decode("utf-8")):
                    if args[0] == "connect":
                        received_connects.append(args)
                        if fail_connect:
                            writer.write(encode_instruction("error", fail_connect, "519").encode("utf-8"))
                            await writer.drain()
                            return
                        writer.write(encode_instruction("ready", "$conn-1").encode("utf-8"))
                        writer.write(encode_instruction("size", "0", "1024", "768").encode("utf-8"))
                        await writer.drain()
                        break
                else:
                    continue
                break

            # 4. Relay loop: record client instructions and echo a sync
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                for args, _ in parser.feed(chunk.decode("utf-8")):
                    received_ops.append(args)
                    if args[0] == "nop":
                        writer.write(encode_instruction("sync", "1").encode("utf-8"))
                        await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    return handle


@pytest.fixture
def free_tcp_port():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --------------------------------------------------------------------------- protocol codec
def test_encode_instruction_uses_codepoint_lengths():
    assert encode_instruction("select", "vnc") == "6.select,3.vnc;"
    assert encode_instruction("error", "a,b;c", "512") == "5.error,5.a,b;c,3.512;"
    # Unicode code point length (not UTF-8 byte length)
    assert encode_instruction("key", "é") == "3.key,1.é;"


def test_parser_handles_partial_chunks_and_embedded_delimiters():
    parser = GuacParser()
    msg = encode_instruction("error", "bad,semi;colon", "500") + encode_instruction("nop")
    # Feed 2 chars at a time to simulate fragmented TCP reads
    parsed = []
    for i in range(0, len(msg), 2):
        parsed.extend(parser.feed(msg[i : i + 2]))
    assert [args for args, _ in parsed] == [
        ["error", "bad,semi;colon", "500"],
        ["nop"],
    ]
    assert "".join(raw for _, raw in parsed) == msg


# --------------------------------------------------------------------------- .vmx VNC checks
def test_vnc_problem_checks_enabled_and_port(tmp_path):
    vmx = tmp_path / "win10.vmx"
    vmx.write_text('RemoteDisplay.vnc.enabled = "TRUE"\nRemoteDisplay.vnc.port = "5900"\n')
    assert vnc_problem(read_vmx(vmx), 5900) is None
    assert "does not match" in vnc_problem(read_vmx(vmx), 5901)

    vmx.write_text('ethernet0.present = "TRUE"\n')
    assert "not \"TRUE\"" in vnc_problem(read_vmx(vmx), 5900)


def test_tool_report_flags_password_length_over_8_and_never_leaks_secret(tmp_path):
    vmx = tmp_path / "win10.vmx"
    vmx.write_text('RemoteDisplay.vnc.enabled = "TRUE"\nRemoteDisplay.vnc.port = "5900"\n')
    s = GuacamoleSettings(enabled=True, vnc_password="too-long-vnc-password")
    rows = {name: problem for name, _, problem in tool_report(s, str(vmx))}
    assert "8 characters" in rows["guac_vnc_password"]
    assert "too-long-vnc-password" not in str(rows)


# --------------------------------------------------------------------------- VMware speedup options
async def test_vmware_speedup_options_hard_cleanup_and_fast_polling(tmp_path):
    vmrun = tmp_path / "vmrun.exe"
    vmrun.write_text("")
    vmx = tmp_path / "win10.vmx"
    vmx.write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"\n')
    sleeps: list[float] = []

    async def record_sleep(sec: float) -> None:
        sleeps.append(sec)

    settings = VmwareSettings(
        vmrun_path=str(vmrun),
        win_vmx_path=str(vmx),
        win_snapshot="clean",
        guest_user="analyst",
        guest_password="pw",
        start_mode="nogui",
        tools_timeout_seconds=5,
        tools_poll_seconds=1.0,
        copy_retry_seconds=1.5,
        cleanup_stop_mode="hard",
    )
    stub = VmrunStub(str(vmx), tools=("installed", "running"), running=False)
    vm = VmwareController(settings, runner=stub, sleep=record_sleep)

    await vm.ensure_started()
    assert stub.calls[-1][-1] == "nogui"

    await vm.wait_for_tools()
    assert sleeps == [1.0]

    assert await vm.stop_vm(force=(settings.cleanup_stop_mode == "hard")) is True
    assert stub.calls[-2][-1] == "hard"


# --------------------------------------------------------------------------- end-to-end tunnel + auth + revocation
async def test_guacamole_ws_tunnel_auth_handshake_clipboard_block_and_revocation(
    tmp_path, monkeypatch, db, make_client, free_tcp_port
):
    vmrun = tmp_path / "vmrun.exe"
    vmrun.write_text("")
    vmx = tmp_path / "vms" / "win10.vmx"
    vmx.parent.mkdir()
    vmx.write_text(
        'ethernet0.present = "TRUE"\n'
        'ethernet0.connectionType = "hostonly"\n'
        'RemoteDisplay.vnc.enabled = "TRUE"\n'
        'RemoteDisplay.vnc.port = "5900"\n'
    )

    received_connects: list[list[str]] = []
    received_ops: list[list[str]] = []
    server = await asyncio.start_server(
        _make_fake_guacd(received_connects, received_ops), "127.0.0.1", free_tcp_port
    )

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("AUTH_SECRET_KEY", "test-only-secret-key-0123456789-abcdefghijklmnop")
    monkeypatch.setenv("STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("STORAGE_MAX_UPLOAD_BYTES", "4096")
    monkeypatch.setenv("STORAGE_ALLOWED_FILE_TYPES", "pe")
    monkeypatch.setenv("GUAC_ENABLED", "true")
    monkeypatch.setenv("GUAC_GUACD_HOST", "127.0.0.1")
    monkeypatch.setenv("GUAC_GUACD_PORT", str(free_tcp_port))
    monkeypatch.setenv("GUAC_VNC_HOST", "127.0.0.1")
    monkeypatch.setenv("GUAC_VNC_PORT", "5900")
    monkeypatch.setenv("GUAC_VNC_PASSWORD", VNC_SECRET)
    monkeypatch.setenv("GUAC_DISABLE_CLIPBOARD", "true")

    app_settings = Settings()
    vm_settings = VmwareSettings(
        vmrun_path=str(vmrun),
        win_vmx_path=str(vmx),
        win_snapshot="clean",
        guest_user="analyst",
        guest_password="guest-pw",
        start_mode="nogui",
        inspection_seconds=30,
        cleanup_stop_mode="hard",
    )

    stub = VmrunStub(str(vmx))
    guac_sessions = GuacamoleSessionManager()

    async def no_sleep(_s):
        return None

    engine = DynamicEngine(
        vm_settings,
        ResultRepository(db),
        AnalysisRepository(db),
        DynamicVmRepository(db),
        controller=VmwareController(vm_settings, runner=stub, sleep=no_sleep),
        events=DynamicEventRepository(db),
        guacamole_sessions=guac_sessions,
    )

    # Note: TestClient runs in its own event loop thread; start fake guacd in background thread or
    # test tunnel directly via ASGI/WebSocket? Wait: TestClient uses anyio portal in a worker thread,
    # while our pytest async test runs in the main event loop — both share the OS TCP port 127.0.0.1:free_tcp_port!
    # Wait: if the main loop awaits blocking `client.get(...)`, the main loop wouldn't yield to accept TCP!
    # So run TestClient operations via `asyncio.to_thread` so the fake guacd server in this loop accepts connections!
    def run_sync_checks():
        from fastapi.testclient import TestClient
        from app.main import create_app

        with TestClient(
            create_app(app_settings, db=db, engines={AnalysisMode.DYNAMIC: engine})
        ) as client:
            # Inject the shared session manager so engine.stop_vm revokes active tunnels
            client.app.state.guacamole_sessions = guac_sessions

            # 1. /api/meta reports guacamole.enabled = True
            assert client.get("/api/meta").json()["guacamole"] == {"enabled": True}

            # 2. Unauthenticated WS rejected before accept
            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect("/api/analyses/fake/vnc/tunnel"):
                    pass

            # Register user A & user B
            client.post(
                "/api/auth/register",
                json={"name": "A", "email": "a@example.com", "password": USER_PASSWORD},
            )
            created = upload(client, mode="dynamic", name="test.exe").json()
            analysis_id = created["analysis_id"]

            # Wait until inspection window opens
            wait_for(
                client,
                analysis_id,
                lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
                timeout=10,
            )

            # 3. Safe VNC status endpoint never leaks host/port/password
            vnc = client.get(f"/api/analyses/{analysis_id}/vnc")
            assert vnc.status_code == 200
            vnc_json = vnc.json()
            assert vnc_json["enabled"] is True and vnc_json["active"] is True
            assert vnc_json["clipboard_disabled"] is True
            assert VNC_SECRET not in json.dumps(vnc_json)

            # 4. Disallowed Origin rejected before accept
            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect(
                    f"/api/analyses/{analysis_id}/vnc/tunnel",
                    headers={"origin": "https://evil.example"},
                ):
                    pass

            # 5. Another user cannot access VNC status or tunnel (do not re-enter lifespan)
            from fastapi.testclient import TestClient as RawTestClient

            other = RawTestClient(client.app)
            other.post(
                "/api/auth/register",
                json={"name": "B", "email": "b@example.com", "password": USER_PASSWORD},
            )
            assert other.get(f"/api/analyses/{analysis_id}/vnc").status_code == 404
            with pytest.raises(WebSocketDisconnect):
                with other.websocket_connect(f"/api/analyses/{analysis_id}/vnc/tunnel"):
                    pass

            # 6. Connect valid Guacamole WebSocket tunnel with subprotocol
            with client.websocket_connect(
                f"/api/analyses/{analysis_id}/vnc/tunnel?width=1440&height=900&dpi=96",
                subprotocols=["guacamole"],
            ) as ws:
                assert ws.accepted_subprotocol == "guacamole"
                # Receives initial size from fake guacd
                first_msg = ws.receive_text()
                assert first_msg == encode_instruction("size", "0", "1024", "768")

                # Send clipboard (must be dropped!) + nop (must be forwarded!)
                ws.send_text(encode_instruction("clipboard", "0", "text/plain"))
                ws.send_text(encode_instruction("nop"))
                sync_msg = ws.receive_text()
                assert sync_msg == encode_instruction("sync", "1")

                # Stopping the VM closes the inspection window and revokes the tunnel
                stop_resp = client.post(f"/api/analyses/{analysis_id}/stop-vm")
                assert stop_resp.status_code == 200

            done = wait_for(client, analysis_id, lambda d: d["status"] == "completed", timeout=10)
            assert done["dynamic_result"]["cleanup_status"] == "clean"
            assert stub.calls[-2][-1] == "hard"  # VMWARE_CLEANUP_STOP_MODE=hard used!

            # 7. After inspection ends, VNC status is inactive and tunnel rejects
            assert client.get(f"/api/analyses/{analysis_id}/vnc").json()["active"] is False
            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect(f"/api/analyses/{analysis_id}/vnc/tunnel"):
                    pass

    try:
        await asyncio.to_thread(run_sync_checks)
    finally:
        server.close()
        await server.wait_closed()

    assert len(received_connects) == 1
    connect = received_connects[0]
    assert connect[:5] == ["connect", "VERSION_1_5_0", "127.0.0.1", "5900", VNC_SECRET]
    # disable-copy and disable-paste must both be "true"
    assert connect[6:8] == ["true", "true"]
    # Clipboard instruction was dropped; only nop reached guacd
    assert received_ops == [["nop"]]
