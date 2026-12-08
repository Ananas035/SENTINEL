"""Apache Guacamole (`guacd`) protocol codec, VNC tunnel bridge, and session manager.

Connects an authenticated browser WebSocket (using `guacamole-common-js`) to a running `guacd`
daemon over TCP so analysts can view and interact with the headless VMware Workstation guest via
VMware's built-in VNC server without exposing `guacd` or VNC directly to the browser.

Security boundaries enforced here:
- `vnc_host`, `vnc_port`, and `vnc_password` stay strictly on the backend and are never sent to
  the browser or included in error messages/logs.
- When `GUAC_DISABLE_CLIPBOARD=true` (default), both `disable-copy`/`disable-paste` are sent to
  `guacd` and any client-sent `clipboard` opcodes are dropped at the tunnel boundary.
- `GuacamoleSessionManager` tracks active WebSockets per `analysis_id` so `DynamicEngine` can
  immediately revoke browser VNC access the moment the inspection window ends or stops.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
from pathlib import Path

from fastapi import WebSocket, WebSocketDisconnect

from app.core.config import GuacamoleSettings

log = logging.getLogger(__name__)

_MAX_ELEMENT_CHARS = 8 * 1024 * 1024  # 8M chars guard against malformed length prefixes
_READ_CHUNK_BYTES = 65536


class GuacamoleError(Exception):
    """Guacamole connection, handshake, or protocol failure (secrets scrubbed)."""


def encode_instruction(*elements: str) -> str:
    """Encode one Guacamole protocol instruction (`<len>.<val>,...;`)."""
    encoded = ",".join(f"{len(item)}.{item}" for item in elements)
    return f"{encoded};"


class GuacParser:
    """Incremental parser for length-prefixed Guacamole instructions.

    Returns `(args, raw_instruction)` pairs so forwarded instructions avoid re-encoding.
    """

    def __init__(self, max_element_chars: int = _MAX_ELEMENT_CHARS) -> None:
        self._buf = ""
        self._max_element_chars = max_element_chars

    def feed(self, text: str) -> list[tuple[list[str], str]]:
        if not text:
            return []
        self._buf += text
        out: list[tuple[list[str], str]] = []
        pos = 0
        instr_start = 0
        args: list[str] = []
        buf = self._buf
        buf_len = len(buf)

        while pos < buf_len:
            dot = buf.find(".", pos)
            if dot == -1:
                break
            len_token = buf[pos:dot]
            if not len_token.isdigit():
                raise GuacamoleError("invalid Guacamole instruction length prefix")
            elem_len = int(len_token)
            if elem_len > self._max_element_chars:
                raise GuacamoleError("Guacamole instruction element exceeds maximum size")
            value_start = dot + 1
            delim_pos = value_start + elem_len
            if delim_pos >= buf_len:
                break
            value = buf[value_start:delim_pos]
            delim = buf[delim_pos]
            if delim not in (",", ";"):
                raise GuacamoleError("invalid Guacamole instruction delimiter")
            args.append(value)
            pos = delim_pos + 1
            if delim == ";":
                out.append((args, buf[instr_start:pos]))
                args = []
                instr_start = pos

        # Keep only the unconsumed tail (starting at the beginning of the incomplete instruction).
        self._buf = buf[instr_start:]
        return out


class GuacamoleSessionManager:
    """Tracks active WebSocket VNC tunnels by `analysis_id` for immediate revocation."""

    def __init__(self) -> None:
        self._sessions: dict[str, set[WebSocket]] = {}

    def register(self, analysis_id: str, websocket: WebSocket) -> None:
        self._sessions.setdefault(analysis_id, set()).add(websocket)

    def unregister(self, analysis_id: str, websocket: WebSocket) -> None:
        sockets = self._sessions.get(analysis_id)
        if not sockets:
            return
        sockets.discard(websocket)
        if not sockets:
            self._sessions.pop(analysis_id, None)

    def active_count(self, analysis_id: str) -> int:
        return len(self._sessions.get(analysis_id, ()))

    async def close_for_analysis(
        self,
        analysis_id: str,
        *,
        code: int = 4000,
        reason: str = "Inspection window ended",
    ) -> int:
        """Close all live VNC tunnels for an analysis immediately."""
        sockets = list(self._sessions.pop(analysis_id, ()))
        for ws in sockets:
            with contextlib.suppress(Exception):
                await ws.close(code=code, reason=reason)
        return len(sockets)

    async def close_all(self) -> None:
        for analysis_id in list(self._sessions):
            await self.close_for_analysis(analysis_id, code=1001, reason="Server shutting down")


def vnc_problem(vmx: dict[str, str], expected_port: int) -> str | None:
    """Validate that VMware VNC is enabled in `.vmx` and matches `GUAC_VNC_PORT`."""
    enabled = vmx.get("remotedisplay.vnc.enabled", "").strip().lower()
    if enabled != "true":
        return 'RemoteDisplay.vnc.enabled is not "TRUE" in the .vmx file'
    port_raw = vmx.get("remotedisplay.vnc.port", "").strip()
    if not port_raw:
        return "RemoteDisplay.vnc.port is not set in the .vmx file"
    if not port_raw.isdigit() or int(port_raw) != expected_port:
        return f"RemoteDisplay.vnc.port ({port_raw}) does not match GUAC_VNC_PORT ({expected_port})"
    return None


def probe_guacd(host: str, port: int, timeout: float = 1.0) -> str | None:
    """Return None when `guacd` accepts TCP connections, else a short diagnostic message."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return None
    except OSError as exc:
        return f"guacd is not reachable at {host}:{port} ({exc.strerror or exc.__class__.__name__})"


def tool_report(settings: GuacamoleSettings, vmx_path: str = "") -> list[tuple[str, str, str | None]]:
    """`(name, role, problem)` rows for the startup check when Guacamole is enabled."""
    if not settings.enabled:
        return []
    host_problem = None if settings.guacd_host else "GUAC_GUACD_HOST is not set"
    guacd_problem = host_problem or probe_guacd(settings.guacd_host, settings.guacd_port, timeout=1.0)
    vnc_host_problem = None if settings.vnc_host else "GUAC_VNC_HOST is not set"
    pw = settings.vnc_password.get_secret_value()
    pw_problem = None if pw else "GUAC_VNC_PASSWORD is not set"
    if not pw_problem and len(pw) > 8:
        pw_problem = "GUAC_VNC_PASSWORD exceeds 8 characters (VNC/RFB truncates passwords at 8 chars)"
    vm_vnc_problem: str | None = None
    if vmx_path:
        path = Path(vmx_path)
        if path.is_file():
            from app.engines.dynamic.vmware import read_vmx

            try:
                vm_vnc_problem = vnc_problem(read_vmx(path), settings.vnc_port)
            except OSError:
                vm_vnc_problem = "the VM .vmx file could not be read"
        else:
            vm_vnc_problem = "needs a valid VMWARE_WIN_VMX_PATH"
    else:
        vm_vnc_problem = "needs VMWARE_WIN_VMX_PATH"

    return [
        ("guacd", "optional for live console", guacd_problem),
        ("guac_vnc_host", "required when GUAC_ENABLED", vnc_host_problem),
        ("guac_vnc_password", "required when GUAC_ENABLED", pw_problem),
        ("vm_vnc_vmx", "required when GUAC_ENABLED", vm_vnc_problem),
    ]


def _clamp_int(raw: str | None, default: int, minimum: int, maximum: int) -> int:
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _scrub(text: str, settings: GuacamoleSettings) -> str:
    cleaned = text
    pw = settings.vnc_password.get_secret_value()
    if pw:
        cleaned = cleaned.replace(pw, "<password>")
    if settings.vnc_host:
        cleaned = cleaned.replace(settings.vnc_host, "<vnc-host>")
    return cleaned


def _build_connect_args(arg_names: list[str], settings: GuacamoleSettings) -> list[str]:
    """Map `guacd` `args` parameter names to configured VNC connection values."""
    values = {
        "hostname": settings.vnc_host,
        "port": str(settings.vnc_port),
        "password": settings.vnc_password.get_secret_value(),
        "read-only": "true" if settings.read_only else "",
        "disable-copy": "true" if settings.disable_clipboard else "",
        "disable-paste": "true" if settings.disable_clipboard else "",
        "autoretry": "3",
        "cursor": "remote",
    }
    connect_values: list[str] = []
    for index, name in enumerate(arg_names):
        if index == 0 and name.startswith("VERSION_"):
            connect_values.append(name)
        else:
            connect_values.append(values.get(name, ""))
    return connect_values


async def _read_next_instruction(
    reader: asyncio.StreamReader,
    parser: GuacParser,
    pending: list[tuple[list[str], str]],
    timeout: float,
) -> tuple[list[str], str]:
    while not pending:
        chunk = await asyncio.wait_for(reader.read(_READ_CHUNK_BYTES), timeout=timeout)
        if not chunk:
            raise GuacamoleError("guacd closed the connection during handshake")
        pending.extend(parser.feed(chunk.decode("utf-8", errors="replace")))
    return pending.pop(0)


async def bridge_vnc_websocket(
    websocket: WebSocket,
    settings: GuacamoleSettings,
    *,
    width: str | None = None,
    height: str | None = None,
    dpi: str | None = None,
) -> None:
    """Perform the `guacd` VNC handshake and relay Guacamole instructions with `websocket`."""
    timeout = float(settings.connect_timeout_seconds)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(settings.guacd_host, settings.guacd_port),
            timeout=timeout,
        )
    except (OSError, TimeoutError) as exc:
        raise GuacamoleError(f"could not connect to guacd ({exc.__class__.__name__})") from None

    parser = GuacParser()
    pending: list[tuple[list[str], str]] = []
    try:
        # 1. Select VNC protocol
        writer.write(encode_instruction("select", "vnc").encode("utf-8"))
        await writer.drain()

        # 2. Read guacd `args` negotiation
        args_instr, _ = await _read_next_instruction(reader, parser, pending, timeout)
        if not args_instr or args_instr[0] != "args":
            if args_instr and args_instr[0] == "error":
                detail = _scrub(args_instr[1] if len(args_instr) > 1 else "handshake error", settings)
                raise GuacamoleError(f"guacd rejected VNC select: {detail}")
            raise GuacamoleError("unexpected guacd handshake response (expected args)")

        # 3. Advertise client capabilities & display size
        w = _clamp_int(width, 1280, 320, 3840)
        h = _clamp_int(height, 720, 240, 2160)
        d = _clamp_int(dpi, 96, 72, 300)
        handshake = (
            encode_instruction("size", str(w), str(h), str(d))
            + encode_instruction("audio")
            + encode_instruction("video")
            + encode_instruction("image", "image/png", "image/jpeg", "image/webp")
            + encode_instruction("connect", *_build_connect_args(args_instr[1:], settings))
        )
        writer.write(handshake.encode("utf-8"))
        await writer.drain()

        # 4. Wait for `ready`
        ready_instr, _ = await _read_next_instruction(reader, parser, pending, timeout)
        if not ready_instr or ready_instr[0] != "ready":
            if ready_instr and ready_instr[0] == "error":
                detail = _scrub(ready_instr[1] if len(ready_instr) > 1 else "VNC connect failed", settings)
                raise GuacamoleError(f"guacd VNC connect failed: {detail}")
            raise GuacamoleError("unexpected guacd response (expected ready)")

        # Forward any buffered post-ready instructions already read in the same chunk.
        for _, raw in pending:
            await websocket.send_text(raw)
        pending.clear()

        async def _guacd_to_ws() -> None:
            while True:
                chunk = await reader.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                instructions = parser.feed(chunk.decode("utf-8", errors="replace"))
                for parsed_args, raw in instructions:
                    if parsed_args and parsed_args[0] == "error":
                        msg = _scrub(parsed_args[1] if len(parsed_args) > 1 else "VNC error", settings)
                        status = parsed_args[2] if len(parsed_args) > 2 else "512"
                        await websocket.send_text(encode_instruction("error", msg, status))
                    else:
                        await websocket.send_text(raw)

        async def _ws_to_guacd() -> None:
            ws_parser = GuacParser()
            while True:
                try:
                    data = await websocket.receive_text()
                except WebSocketDisconnect:
                    break
                for parsed_args, raw in ws_parser.feed(data):
                    if not parsed_args:
                        continue
                    # Enforce clipboard isolation even if a modified client sends clipboard opcodes.
                    if settings.disable_clipboard and parsed_args[0] == "clipboard":
                        continue
                    if settings.read_only and parsed_args[0] in {"key", "mouse"}:
                        continue
                    writer.write(raw.encode("utf-8"))
                await writer.drain()

        t_in = asyncio.create_task(_guacd_to_ws())
        t_out = asyncio.create_task(_ws_to_guacd())
        done, active = await asyncio.wait({t_in, t_out}, return_when=asyncio.FIRST_COMPLETED)
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
        for task in done:
            exc = task.exception()
            if exc is not None and not isinstance(exc, (WebSocketDisconnect, asyncio.CancelledError)):
                raise exc
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
