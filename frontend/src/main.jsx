/**
 * Application entry point: starts the React app inside the #root element of index.html.
 *
 * Wraps <App /> in React.StrictMode (extra checks during development) and BrowserRouter
 * (URL-based routing, so every page has its own address). Also imports the global stylesheet
 * (styles/index.css), so Tailwind and the shared classes are loaded once for the whole app.
 * No logic lives here. The route table is in app/App.jsx.
 */
import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import App from './app/App.jsx';
import './styles/index.css';

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </React.StrictMode>,
);
