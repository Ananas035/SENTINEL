/**
 * Accessible on/off switch for the analysis settings forms.
 *
 * Props: checked, onChange(newBoolean), label, hint (optional help text under the label) and
 * disabled.
 * It is built on a real, visually hidden checkbox, so it works with the keyboard and screen
 * readers and shows a focus ring. The whole row is a <label>, so clicking the text toggles it
 * too. It keeps no state of its own: the parent owns the value.
 * Used by the static and dynamic new-analysis pages (features/new-analysis/).
 */
export default function Toggle({ checked, onChange, label, hint, disabled = false }) {
  return (
    <label className={`flex items-start justify-between gap-4 ${disabled ? 'opacity-50' : 'cursor-pointer'}`}>
      <span>
        <span className="block text-sm font-medium text-slate-100">{label}</span>
        {hint ? <span className="mt-0.5 block text-xs text-slate-400">{hint}</span> : null}
      </span>
      <span className="relative mt-0.5 inline-flex shrink-0">
        <input
          type="checkbox"
          className="peer sr-only"
          checked={checked}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span className="h-6 w-11 rounded-full bg-slate-700 transition peer-checked:bg-sky-400 peer-focus-visible:ring-2 peer-focus-visible:ring-sky-300/70" />
        <span className="absolute left-0.5 top-0.5 h-5 w-5 rounded-full bg-white shadow transition peer-checked:translate-x-5" />
      </span>
    </label>
  );
}
