import { useApp } from "../state/app";
import { leaves } from "../lib/layout";

export function TabBar() {
  const app = useApp();
  return (
    <div className="tq-tabbar" role="tablist" aria-label="Terminal tabs">
      {app.tabs.map((t) => {
        const active = t.id === app.activeTab;
        const panes = leaves(t.root).length;
        return (
          <div
            key={t.id}
            role="tab"
            aria-selected={active}
            tabIndex={0}
            className={`tq-tab ${active ? "tq-tab-active" : ""}`}
            onClick={() => app.setActiveTab(t.id)}
            onDoubleClick={() => app.setDialog({ kind: "rename-tab", tabId: t.id })}
            onKeyDown={(e) => {
              if (e.key === "Enter") app.setActiveTab(t.id);
              if (e.key === "F2") app.setDialog({ kind: "rename-tab", tabId: t.id });
            }}
            onAuxClick={(e) => {
              if (e.button === 1) app.closeTab(t.id);
            }}
            title="Double-click to rename"
          >
            <span className="truncate">{t.title}</span>
            {panes > 1 && <span className="tq-count">{panes}</span>}
            <button
              className="tq-tab-close"
              aria-label={`Close tab ${t.title}`}
              title="Close tab (sessions keep running)"
              onClick={(e) => {
                e.stopPropagation();
                app.closeTab(t.id);
              }}
            >
              ✕
            </button>
          </div>
        );
      })}
      <button className="tq-tab-new" aria-label="New tab" title="New tab (Ctrl+Shift+T)" onClick={() => app.setDialog({ kind: "new-session" })}>
        +
      </button>
      <div className="flex-1" />
      <button className="tq-btn-ghost" title="Split right (Ctrl+Shift+D)" aria-label="Split right" onClick={() => app.splitFocused("row")} disabled={!app.activeTab}>
        ◫
      </button>
      <button className="tq-btn-ghost" title="Split down (Ctrl+Shift+E)" aria-label="Split down" onClick={() => app.splitFocused("column")} disabled={!app.activeTab}>
        ⊟
      </button>
      <button className="tq-btn-ghost" title="Command palette (Ctrl+Shift+P)" aria-label="Command palette" onClick={() => app.setPaletteOpen(true)}>
        ⌘
      </button>
    </div>
  );
}
