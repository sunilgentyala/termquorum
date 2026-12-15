import { useMemo, useState } from "react";
import { useApp } from "../state/app";
import { commands } from "../lib/commands";
import { fuzzyFilter } from "../lib/fuzzy";

export function CommandPalette() {
  const app = useApp();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const all = useMemo(() => commands(app).filter((c) => !c.enabled || c.enabled(app)), [app]);
  const shown = fuzzyFilter(all, q, (c) => c.title).slice(0, 14);
  const close = () => app.setPaletteOpen(false);
  const run = (i: number) => {
    const c = shown[i];
    if (!c) return;
    close();
    c.run(app);
  };
  return (
    <div className="tq-overlay" onMouseDown={close}>
      <div className="tq-palette" role="dialog" aria-label="Command palette" onMouseDown={(e) => e.stopPropagation()}>
        <input
          autoFocus
          className="tq-palette-input"
          placeholder="Type a command"
          aria-label="Command"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setSel(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setSel((s) => Math.min(shown.length - 1, s + 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setSel((s) => Math.max(0, s - 1));
            } else if (e.key === "Enter") {
              run(sel);
            } else if (e.key === "Escape") {
              close();
            }
          }}
        />
        <ul role="listbox" className="tq-palette-list">
          {shown.map((c, i) => (
            <li
              key={c.id}
              role="option"
              aria-selected={i === sel}
              className={`tq-palette-item ${i === sel ? "tq-palette-sel" : ""}`}
              onMouseEnter={() => setSel(i)}
              onClick={() => run(i)}
            >
              <span>{c.title}</span>
              {c.shortcut && <kbd>{c.shortcut}</kbd>}
            </li>
          ))}
          {shown.length === 0 && <li className="tq-empty px-3 py-2">No matching command.</li>}
        </ul>
      </div>
    </div>
  );
}
