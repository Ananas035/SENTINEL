/**
 * Sign-in and create-account page, centered, with the animated radar-shield crest.
 *
 * One component with two tabs ("Sign in" and "Create account"). Prop initialTab picks the
 * starting tab. It uses AuthProvider (login, register) and reads /api/meta through metaApi to
 * learn whether sign-up is allowed and what minimum password length to display (it assumes 10
 * if /api/meta cannot be read). The sign-up tab is disabled when the server turns sign-up off.
 *
 * After a successful sign-in, or if the user is already signed in, it redirects to the page
 * the user originally asked for, or to "/". Server error messages are shown as text. This page
 * only collects credentials and sends them; the password rules and the session itself are
 * enforced by the backend, and the page never stores the password or a token.
 */
import { useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, Lock, Mail, User } from 'lucide-react';
import RadarShield from './RadarShield.jsx';
import { useAuth } from './AuthProvider.jsx';
import { metaApi } from '../../api/meta.js';
import { ErrorBanner, Spinner } from '../../components/ui.jsx';

function Field({ id, label, icon: Icon, type = 'text', value, onChange, autoComplete, right, placeholder }) {
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <div className="relative">
        <Icon className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
        <input
          id={id}
          type={type}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          placeholder={placeholder}
          required
          className="field pl-10 pr-10"
        />
        {right}
      </div>
    </div>
  );
}

export default function AuthPage({ initialTab = 'login' }) {
  const { user, loading, login, register } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [tab, setTab] = useState(initialTab);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [meta, setMeta] = useState(null);

  useEffect(() => {
    metaApi.get().then(setMeta).catch(() => setMeta(null));
  }, []);

  const signupAllowed = meta?.auth?.allow_registration !== false;
  const minLen = meta?.auth?.min_password_length ?? 10;
  const isRegister = tab === 'register';

  if (!loading && user) return <Navigate to={location.state?.from?.pathname || '/'} replace />;

  const submit = async (event) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      if (isRegister) await register(name.trim(), email.trim(), password);
      else await login(email.trim(), password);
      navigate(location.state?.from?.pathname || '/', { replace: true });
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const switchTab = (next) => {
    setTab(next);
    setError(null);
  };

  return (
    <main className="relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-10">
      <div className="grid-bg pointer-events-none absolute inset-0 opacity-70" />
      <div className="relative w-full max-w-[420px] animate-fadeIn">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="relative">
            <div className="absolute inset-0 -z-10 scale-150 rounded-full bg-sky-400/20 blur-3xl" />
            <RadarShield size={118} />
          </div>
          <h1 className="mt-4 text-3xl font-semibold tracking-tight text-white">Sentinel</h1>
          <p className="mt-1 text-sm text-slate-400">Interactive malware analysis platform</p>
        </div>

        <div className="card p-6 sm:p-7">
          <div className="mb-6 grid grid-cols-2 rounded-xl border border-white/10 bg-slate-950/40 p-1" role="tablist">
            {[
              ['login', 'Sign in'],
              ['register', 'Create account'],
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={tab === id}
                disabled={id === 'register' && !signupAllowed}
                onClick={() => switchTab(id)}
                className={`rounded-lg px-3 py-2 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${
                  tab === id ? 'bg-sky-400 text-slate-950 shadow' : 'text-slate-300 hover:text-white'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <form onSubmit={submit} className="space-y-4" noValidate={false}>
            {isRegister ? (
              <Field id="name" label="Name" icon={User} value={name} onChange={setName} autoComplete="name" placeholder="Ada Lovelace" />
            ) : null}
            <Field id="email" label="Email" icon={Mail} type="email" value={email} onChange={setEmail} autoComplete="email" placeholder="you@example.com" />
            <Field
              id="password"
              label="Password"
              icon={Lock}
              type={showPw ? 'text' : 'password'}
              value={password}
              onChange={setPassword}
              autoComplete={isRegister ? 'new-password' : 'current-password'}
              placeholder={isRegister ? `At least ${minLen} characters` : '••••••••••'}
              right={
                <button
                  type="button"
                  onClick={() => setShowPw((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-slate-400 hover:text-white"
                  aria-label={showPw ? 'Hide password' : 'Show password'}
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              }
            />

            {error ? <ErrorBanner title={isRegister ? 'Could not create account' : 'Sign-in failed'} message={error} /> : null}

            <button type="submit" className="btn-primary w-full" disabled={busy}>
              {busy ? <Spinner className="h-4 w-4" /> : null}
              {isRegister ? 'Create account' : 'Sign in'}
            </button>
          </form>

          {!signupAllowed ? (
            <p className="mt-4 text-center text-xs text-slate-500">Sign-up is disabled on this server.</p>
          ) : null}
        </div>

        <p className="mt-5 text-center text-xs text-slate-500">
          Local lab use only. Never execute untrusted samples on the host.
        </p>
      </div>
    </main>
  );
}
