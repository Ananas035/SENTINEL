/**
 * Route table of the whole app: which URL shows which page.
 *
 * Public: /login and /register (the same AuthPage component, opened on a different tab).
 * Protected (RequireAuth first, then the AppShell layout with the sidebar):
 *   /                       home: start an analysis or see recent runs
 *   /analyze/static         new static analysis
 *   /analyze/dynamic        new dynamic analysis
 *   /analyses               history of the signed-in user's runs
 *   /analyses/:analysisId   one run: progress, then its result
 * Any unknown URL redirects to /. Everything sits inside AuthProvider, so every page can read
 * the current user. The pages themselves live in src/features/; this file only wires them up.
 */
import { Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from '../features/auth/AuthProvider.jsx';
import AuthPage from '../features/auth/AuthPage.jsx';
import RequireAuth from './RequireAuth.jsx';
import AppShell from './layout/AppShell.jsx';
import HomePage from '../features/home/HomePage.jsx';
import StaticNewPage from '../features/new-analysis/StaticNewPage.jsx';
import DynamicNewPage from '../features/new-analysis/DynamicNewPage.jsx';
import HistoryPage from '../features/history/HistoryPage.jsx';
import AnalysisPage from '../features/analysis/AnalysisPage.jsx';


export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<AuthPage initialTab="login" />} />
        <Route path="/register" element={<AuthPage initialTab="register" />} />
        <Route element={<RequireAuth />}>
          <Route element={<AppShell />}>
            <Route index element={<HomePage />} />
            <Route path="analyze/static" element={<StaticNewPage />} />
            <Route path="analyze/dynamic" element={<DynamicNewPage />} />
            <Route path="analyses" element={<HistoryPage />} />
            <Route path="analyses/:analysisId" element={<AnalysisPage />} />
          </Route>
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AuthProvider>
  );
}
