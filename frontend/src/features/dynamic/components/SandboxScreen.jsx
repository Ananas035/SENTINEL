/**
 * VM desktop console pane backed by Apache Guacamole (`guacamole-common-js`) over WebSockets.
 *
 * When `live` and `guacamoleEnabled` are true (during an active `inspection_window`), opens an
 * authenticated WebSocket tunnel to `/api/analyses/{analysisId}/vnc/tunnel`, renders the headless
 * VMware guest display, and scopes mouse/keyboard input to the focused viewport. Clipboard and
 * file-transfer channels remain disabled at the backend tunnel.
 *
 * When the run has finished (VM powered off) or Guacamole is disabled, shows an explicit status
 * card instead of pretending a live console is attached.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import Guacamole from 'guacamole-common-js';
import { Keyboard, Maximize2, Minimize2, MonitorPlay, RefreshCw, ShieldCheck } from 'lucide-react';
import { analysesApi, vncTunnelUrl } from '../../../api/analyses.js';

const STATE_LABEL = {
  idle: 'idle',
  connecting: 'connecting',
  connected: 'live',
  disconnected: 'disconnected',
  error: 'error',
};

const STATE_BADGE = {
  connected: 'border-emerald-400/30 bg-emerald-500/15 text-emerald-200',
  connecting: 'border-cyan-400/30 bg-cyan-500/15 text-cyan-200',
  error: 'border-rose-400/30 bg-rose-500/15 text-rose-200',
  disconnected: 'border-amber-400/30 bg-amber-500/15 text-amber-200',
  idle: 'border-white/10 bg-white/[0.06] text-slate-400',
};

function GuacamoleLiveCanvas({ analysisId, onConnectionChange }) {
  const sectionRef = useRef(null);
  const viewportRef = useRef(null);
  const displayMountRef = useRef(null);
  const clientRef = useRef(null);
  const keyboardRef = useRef(null);
  const [connState, setConnState] = useState('connecting');
  const [errorText, setErrorText] = useState(null);
  const [focused, setFocused] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  const [sessionEpoch, setSessionEpoch] = useState(0);

  const updateState = useCallback(
    (next, err = null) => {
      setConnState(next);
      setErrorText(err);
      if (onConnectionChange) onConnectionChange(next);
    },
    [onConnectionChange],
  );

  useEffect(() => {
    const viewport = viewportRef.current;
    const mount = displayMountRef.current;
    if (!viewport || !mount || !analysisId) return undefined;

    let cancelled = false;
    let client = null;
    let keyboard = null;
    let mouse = null;
    let observer = null;

    const connect = async () => {
      updateState('connecting', null);
      let vncInfo;
      try {
        vncInfo = await analysesApi.vncStatus(analysisId);
      } catch (err) {
        if (!cancelled) updateState('error', err?.message || 'Could not query VNC session status.');
        return;
      }
      if (cancelled) return;
      if (!vncInfo?.enabled || !vncInfo?.active) {
        updateState('disconnected', 'VNC console is not active for this inspection window.');
        return;
      }

      const tunnel = new Guacamole.WebSocketTunnel(vncTunnelUrl(analysisId));
      client = new Guacamole.Client(tunnel);
      clientRef.current = client;

      const display = client.getDisplay();
      const displayEl = display.getElement();
      displayEl.style.margin = '0 auto';
      mount.innerHTML = '';
      mount.appendChild(displayEl);

      const rescale = () => {
        const w = display.getWidth();
        const h = display.getHeight();
        if (!w || !h || !viewport) return;
        const rect = viewport.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        const scale = Math.min(rect.width / w, rect.height / h);
        display.scale(scale);
      };

      display.onresize = rescale;
      observer = new ResizeObserver(rescale);
      observer.observe(viewport);

      mouse = new Guacamole.Mouse(displayEl);
      mouse.onmousedown =
        mouse.onmouseup =
        mouse.onmousemove =
          (mouseState) => {
            if (mouseState.down) viewport.focus();
            client.sendMouseState(mouseState);
          };

      keyboard = new Guacamole.Keyboard(viewport);
      keyboardRef.current = keyboard;
      keyboard.onkeydown = (keysym) => {
        client.sendKeyEvent(1, keysym);
        return false;
      };
      keyboard.onkeyup = (keysym) => {
        client.sendKeyEvent(0, keysym);
      };

      client.onstatechange = (state) => {
        if (cancelled) return;
        if (state === 3) updateState('connected', null);
        else if (state === 1 || state === 2) updateState('connecting', null);
        else if (state === 5) updateState('disconnected', null);
      };

      client.onerror = (status) => {
        if (!cancelled) {
          updateState('error', status?.message || `Guacamole client error (${status?.code ?? 'unknown'})`);
        }
      };
      tunnel.onerror = (status) => {
        if (!cancelled) {
          updateState('error', status?.message || `VNC tunnel closed (${status?.code ?? 'error'})`);
        }
      };

      const rect = viewport.getBoundingClientRect();
      const width = Math.max(800, Math.round(rect.width || 1280));
      const height = Math.max(600, Math.round(rect.height || 720));
      const dpi = Math.round((window.devicePixelRatio || 1) * 96);
      client.connect(`width=${width}&height=${height}&dpi=${dpi}`);
    };

    connect();

    return () => {
      cancelled = true;
      if (observer) observer.disconnect();
      if (keyboard) {
        keyboard.onkeydown = null;
        keyboard.onkeyup = null;
        keyboard.reset();
      }
      if (mouse) {
        mouse.onmousedown = null;
        mouse.onmouseup = null;
        mouse.onmousemove = null;
      }
      if (client) {
        try {
          client.disconnect();
        } catch {
          // ignore cleanup errors on already-closed tunnel
        }
      }
      if (mount) mount.innerHTML = '';
      clientRef.current = null;
      keyboardRef.current = null;
    };
  }, [analysisId, sessionEpoch, updateState]);

  useEffect(() => {
    const onFsChange = () => setFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  const sendCtrlAltDel = () => {
    const client = clientRef.current;
    if (!client || connState !== 'connected') return;
    const keys = [0xffe3, 0xffe9, 0xffff]; // Ctrl_L, Alt_L, Delete
    keys.forEach((k) => client.sendKeyEvent(1, k));
    [...keys].reverse().forEach((k) => client.sendKeyEvent(0, k));
    viewportRef.current?.focus();
  };

  const toggleFullscreen = async () => {
    const target = sectionRef.current;
    if (!target) return;
    if (document.fullscreenElement) {
      await document.exitFullscreen();
    } else if (target.requestFullscreen) {
      await target.requestFullscreen();
    }
  };

  return (
    <div ref={sectionRef} className="flex flex-col bg-slate-950">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] bg-slate-900/70 px-3 py-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-medium uppercase tracking-wider ${STATE_BADGE[connState] || STATE_BADGE.idle}`}
          >
            <span className="h-1.5 w-1.5 rounded-full bg-current" />
            {STATE_LABEL[connState] || connState}
          </span>
          <span className="inline-flex items-center gap-1 rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-slate-400">
            <ShieldCheck className="h-3 w-3 text-emerald-300" />
            Clipboard disabled
          </span>
          {focused ? (
            <span className="inline-flex items-center gap-1 text-cyan-300">
              <Keyboard className="h-3 w-3" /> Keyboard captured (click outside to release)
            </span>
          ) : (
            <span className="text-slate-500">Click screen to capture keyboard</span>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={sendCtrlAltDel}
            disabled={connState !== 'connected'}
            className="rounded border border-white/10 bg-white/[0.04] px-2 py-1 text-[11px] text-slate-300 transition hover:bg-white/[0.08] disabled:opacity-40"
          >
            Ctrl+Alt+Del
          </button>
          <button
            type="button"
            onClick={() => setSessionEpoch((e) => e + 1)}
            className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-1 text-[11px] text-slate-300 transition hover:bg-white/[0.08]"
            title="Reconnect VNC tunnel"
          >
            <RefreshCw className="h-3 w-3" /> Reconnect
          </button>
          <button
            type="button"
            onClick={toggleFullscreen}
            className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-1 text-[11px] text-slate-300 transition hover:bg-white/[0.08]"
            title={fullscreen ? 'Exit fullscreen' : 'Fullscreen'}
          >
            {fullscreen ? <Minimize2 className="h-3 w-3" /> : <Maximize2 className="h-3 w-3" />}
          </button>
        </div>
      </div>

      <div
        ref={viewportRef}
        tabIndex={0}
        onFocus={() => setFocused(true)}
        onBlur={() => {
          setFocused(false);
          keyboardRef.current?.reset();
        }}
        onClick={() => viewportRef.current?.focus()}
        className={`relative flex w-full items-center justify-center overflow-hidden bg-black outline-none ${
          fullscreen ? 'flex-1' : 'aspect-[16/9]'
        } ${focused ? 'ring-1 ring-inset ring-cyan-400/50' : ''}`}
      >
        <div ref={displayMountRef} className="flex h-full w-full items-center justify-center" />
        {connState !== 'connected' ? (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-slate-950/80 px-6 text-center">
            <div className="max-w-sm">
              <MonitorPlay className="mx-auto h-9 w-9 text-cyan-300/70" />
              <p className="mt-2.5 text-sm font-medium text-slate-200">
                {connState === 'connecting'
                  ? 'Connecting to headless VM via Guacamole…'
                  : connState === 'error'
                    ? 'VNC connection failed'
                    : 'VNC session disconnected'}
              </p>
              {errorText ? (
                <p className="mt-1 text-xs text-rose-300">{errorText}</p>
              ) : (
                <p className="mt-1 text-xs text-slate-400">
                  Ensure guacd is running and VMware VNC is enabled on the guest .vmx.
                </p>
              )}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export default function SandboxScreen({
  result = null,
  analysisId = null,
  live = false,
  guacamoleEnabled = false,
}) {
  const [liveBadge, setLiveBadge] = useState(live && guacamoleEnabled ? 'connecting' : 'not connected');
  const guestOs = result?.environment?.guest_os || 'windows';
  const guestSamplePath = result?.environment?.guest_sample_path;

  return (
    <section className="card overflow-hidden">
      <div className="flex items-center justify-between border-b border-white/[0.08] bg-slate-950/40 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full bg-rose-400/80" />
          <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
          <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
          <span className="ml-3 text-xs text-slate-300">Sandbox · {guestOs} guest (VNC)</span>
        </div>
        <span className="rounded-md bg-white/[0.06] px-2 py-0.5 text-[10px] uppercase tracking-wider text-slate-400">
          {live && guacamoleEnabled ? STATE_LABEL[liveBadge] || liveBadge : result ? 'session ended' : 'not connected'}
        </span>
      </div>

      {live && guacamoleEnabled && analysisId ? (
        <GuacamoleLiveCanvas analysisId={analysisId} onConnectionChange={setLiveBadge} />
      ) : (
        <div className="relative flex aspect-[16/9] items-center justify-center overflow-hidden bg-gradient-to-br from-slate-800 via-slate-900 to-slate-950">
          <div className="grid-bg absolute inset-0 opacity-60" />
          <div className="relative max-w-sm px-6 text-center">
            <MonitorPlay className="mx-auto h-10 w-10 text-slate-500" />
            <p className="mt-3 text-sm font-medium text-slate-200">
              {live
                ? 'Guacamole VNC console is disabled'
                : 'VM console closed after inspection'}
            </p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {live
                ? 'Set GUAC_ENABLED=true in backend/.env and start guacd (see guacamole/GUACAMOLE_VMWARE_SETUP.md) to view and interact with the headless VM here.'
                : guacamoleEnabled
                  ? 'The inspection window ended, the staged sample was removed, and the VM was powered off.'
                  : 'This run restores and boots the VM, stages and verifies the sample, then removes it and powers the VM off.'}
            </p>
            {guestSamplePath ? (
              <p className="mt-3 break-all rounded-lg bg-slate-950/60 px-3 py-2 text-left font-mono text-[11px] text-slate-300">
                Guest sample: {guestSamplePath}
              </p>
            ) : null}
          </div>
        </div>
      )}
    </section>
  );
}
