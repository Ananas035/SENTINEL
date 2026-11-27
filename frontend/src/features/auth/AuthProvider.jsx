/**
 * React context that holds the signed-in user for the whole app.
 *
 * Exports AuthProvider (wrap the app in it) and useAuth() (read it anywhere inside). useAuth
 * returns { user, loading, login, register, logout }. On start the provider asks the backend
 * who the current user is (authApi.me); "loading" stays true until that answer arrives, and
 * "user" is null when nobody is signed in.
 *
 * The session lives in an httpOnly cookie set by the backend, so this code never sees or
 * stores a token. logout always clears the local user, even if the request to the server
 * fails. useAuth throws a clear error if it is used outside AuthProvider.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { authApi } from '../../api/auth.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    authApi
      .me()
      .then((u) => !cancelled && setUser(u))
      .catch(() => !cancelled && setUser(null))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, []);

  const login = useCallback(async (email, password) => setUser(await authApi.login(email, password)), []);
  const register = useCallback(
    async (name, email, password) => setUser(await authApi.register(name, email, password)),
    [],
  );
  const logout = useCallback(async () => {
    try {
      await authApi.logout();
    } finally {
      setUser(null);
    }
  }, []);

  const value = useMemo(
    () => ({ user, loading, login, register, logout }),
    [user, loading, login, register, logout],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}
