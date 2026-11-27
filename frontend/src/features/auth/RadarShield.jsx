/**
 * The Sentinel logo: a shield with an animated radar sweep inside it.
 *
 * Purely decorative branding, drawn as inline SVG. Props: size (width in pixels, default 120),
 * animated (default true; false gives a still image) and className. The sweep, the outgoing
 * ping and the green contact dots use CSS animation classes defined in the Tailwind config and
 * styles/index.css, which also handle prefers-reduced-motion. Gradient and clip IDs are made
 * unique with useId, so several crests can be on one page. Used by AuthPage. It has no data and
 * no logic, and it says nothing about any analysis.
 */
import { useId } from 'react';

/**
 * Sentinel crest: a shield with an animated radar sweep inside.
 * Pure SVG + CSS animation (respects prefers-reduced-motion via index.css).
 */
export default function RadarShield({ size = 120, animated = true, className = '' }) {
  const uid = useId().replace(/:/g, '');
  const cx = 50;
  const cy = 60;
  const shield = 'M50 4 L90 18 V58 C90 88 70 106 50 116 C30 106 10 88 10 58 V18 Z';
  const inner = 'M50 11 L83 22.5 V57 C83 83 66 99 50 108 C34 99 17 83 17 57 V22.5 Z';

  const blips = [
    { x: 64, y: 44, d: '0s' },
    { x: 38, y: 72, d: '1.3s' },
    { x: 60, y: 76, d: '2.4s' },
  ];

  return (
    <svg
      viewBox="0 0 100 120"
      width={size}
      height={(size * 120) / 100}
      className={className}
      role="img"
      aria-label="Sentinel shield with radar"
    >
      <defs>
        <linearGradient id={`${uid}-rim`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#7dd3fc" />
          <stop offset="55%" stopColor="#38bdf8" />
          <stop offset="100%" stopColor="#a78bfa" />
        </linearGradient>
        <linearGradient id={`${uid}-fill`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#2f3d5c" />
          <stop offset="100%" stopColor="#1f2940" />
        </linearGradient>
        <radialGradient id={`${uid}-glow`} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.28" />
          <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={`${uid}-sweep`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="#7dd3fc" stopOpacity="0" />
          <stop offset="100%" stopColor="#7dd3fc" stopOpacity="0.75" />
        </linearGradient>
        <clipPath id={`${uid}-clip`}>
          <path d={inner} />
        </clipPath>
      </defs>

      {/* crest body */}
      <path d={shield} fill={`url(#${uid}-fill)`} stroke={`url(#${uid}-rim)`} strokeWidth="3" strokeLinejoin="round" />
      <path d={inner} fill="none" stroke="#7dd3fc" strokeOpacity="0.35" strokeWidth="0.8" />

      <g clipPath={`url(#${uid}-clip)`}>
        <circle cx={cx} cy={cy} r="44" fill={`url(#${uid}-glow)`} />

        {/* range rings + crosshair */}
        {[12, 24, 36].map((r) => (
          <circle key={r} cx={cx} cy={cy} r={r} fill="none" stroke="#7dd3fc" strokeOpacity="0.38" strokeWidth="0.8" />
        ))}
        <line x1={cx - 44} y1={cy} x2={cx + 44} y2={cy} stroke="#7dd3fc" strokeOpacity="0.25" strokeWidth="0.7" />
        <line x1={cx} y1={cy - 46} x2={cx} y2={cy + 50} stroke="#7dd3fc" strokeOpacity="0.25" strokeWidth="0.7" />

        {/* outgoing ping */}
        {animated ? (
          <circle
            cx={cx}
            cy={cy}
            r="36"
            fill="none"
            stroke="#7dd3fc"
            strokeWidth="1.2"
            className="animate-radarPing"
            style={{ transformOrigin: `${cx}px ${cy}px`, transformBox: 'view-box' }}
          />
        ) : null}

        {/* rotating sweep */}
        <g
          className={animated ? 'animate-radarSweep' : ''}
          style={{ transformOrigin: `${cx}px ${cy}px`, transformBox: 'view-box' }}
        >
          <path d={`M${cx} ${cy} L${cx + 46} ${cy} A46 46 0 0 0 ${cx + 46 * Math.cos(-0.75)} ${cy + 46 * Math.sin(-0.75)} Z`} fill={`url(#${uid}-sweep)`} />
          <line x1={cx} y1={cy} x2={cx + 46} y2={cy} stroke="#bae6fd" strokeWidth="1.4" strokeLinecap="round" />
        </g>

        {/* contacts */}
        {blips.map((b) => (
          <circle
            key={b.d}
            cx={b.x}
            cy={b.y}
            r="2"
            fill="#4ade80"
            className={animated ? 'animate-blip' : ''}
            style={{ animationDelay: b.d }}
          />
        ))}
        <circle cx={cx} cy={cy} r="2.4" fill="#e0f2fe" />
      </g>

      {/* crest notch */}
      <path d="M44 4.8 L50 8.4 L56 4.8" fill="none" stroke="#e0f2fe" strokeOpacity="0.8" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
