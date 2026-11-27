/**
 * Route guard for the pages that need a signed-in user.
 *
 * Reads { user, loading } from the auth context (features/auth/AuthProvider.jsx).
 *  - While the session is still being checked it shows a spinner, so a page refresh does not
 *    flash the login page.
 *  - With no user it redirects to /login and passes the requested location in router state
 *    (state.from), which the login page uses to send the user back afterwards.
 *  - With a user it renders the nested routes through <Outlet />.
 * This is a convenience for the UI, not a security boundary: the backend checks the session
 * cookie on every API call, so hiding a page here does not protect any data by itself.
 */
import { Navigate, Outlet, useLocation } from 'react-router-dom';
import { useAuth } from '../features/auth/AuthProvider.jsx';
import { Spinner } from '../components/ui.jsx';

export default function RequireAuth() {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Spinner className="h-6 w-6 text-sky-300" />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location }} />;
  return <Outlet />;
}
