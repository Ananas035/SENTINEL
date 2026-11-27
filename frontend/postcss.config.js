/**
 * PostCSS pipeline that Vite runs on every CSS file.
 *
 * Step 1, Tailwind: turns the utility classes used in the JSX into real CSS
 * (configured in tailwind.config.js).
 * Step 2, Autoprefixer: adds vendor prefixes so the CSS works in older browsers.
 * No custom logic lives here.
 */
export default {
  plugins: {
    tailwindcss: {},
    autoprefixer: {},
  },
};
