/**
 * Tailwind CSS theme for the Sentinel console: colours, fonts, shadows and animations.
 *
 * Which classes get generated: Tailwind scans index.html and every .js/.jsx file under src/.
 * Colours: the built-in `slate` scale is overridden with softer, mid-tone values, so every
 * existing `slate-*` class gets the lighter look without editing components. `ink` is the page
 * and panel background scale. `sentinel` holds the accent colours (green, cyan, amber, red,
 * violet).
 * Also defines: fonts (Inter for text, JetBrains Mono for code and hashes), the `glow` and
 * `card` shadows, an `opacity-12` step, and the animations fadeIn, radarSweep, radarPing and
 * blip (the radar ones animate the shield crest in features/auth/RadarShield.jsx).
 */

/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      opacity: { 12: '0.12' },
      colors: {
        slate: {
          50: '#f4f7fb',
          100: '#e8edf5',
          200: '#d6deea',
          300: '#b7c3d6',
          400: '#92a2bb',
          500: '#71829d',
          600: '#576781',
          700: '#435069',
          800: '#33405a',
          900: '#2a3650',
          950: '#222d44',
        },
        ink: {
          950: '#202a40',
          900: '#253049',
          850: '#2a3650',
          800: '#303d58',
          700: '#3b4966',
        },
        sentinel: {
          green: '#4ade80',
          cyan: '#38bdf8',
          amber: '#fbbf24',
          red: '#fb7185',
          violet: '#a78bfa',
        },
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 50px -12px rgba(56, 189, 248, 0.4)',
        card: '0 18px 40px -28px rgba(10, 16, 32, 0.7)',
      },
      keyframes: {
        fadeIn: {
          '0%': { opacity: '0', transform: 'translateY(6px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        radarSweep: {
          '0%': { transform: 'rotate(0deg)' },
          '100%': { transform: 'rotate(360deg)' },
        },
        radarPing: {
          '0%': { opacity: '0', transform: 'scale(0.4)' },
          '20%': { opacity: '0.9' },
          '100%': { opacity: '0', transform: 'scale(1.15)' },
        },
        blip: {
          '0%, 100%': { opacity: '0.15' },
          '50%': { opacity: '1' },
        },
      },
      animation: {
        fadeIn: 'fadeIn 300ms ease-out both',
        radarSweep: 'radarSweep 4s linear infinite',
        radarPing: 'radarPing 3s ease-out infinite',
        blip: 'blip 4s ease-in-out infinite',
      },
    },
  },
  plugins: [],
};
