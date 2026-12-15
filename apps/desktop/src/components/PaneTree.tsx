import { useRef } from "react";
import type { PaneNode, Tab } from "../lib/layout";
import { useApp } from "../state/app";
import { TerminalView } from "./TerminalView";

export function PaneTree({ tab, visible }: { tab: Tab; visible: boolean }) {
  return (
    <div className="h-full w-full" style={{ display: visible ? "block" : "none" }} data-testid="tab-body" data-tab={tab.id}>
      <Node node={tab.root} tab={tab} visible={visible} />
    </div>
  );
}

function Node({ node, tab, visible }: { node: PaneNode; tab: Tab; visible: boolean }) {
  if (node.kind === "leaf") {
    return <TerminalView tabId={tab.id} paneId={node.id} sessionId={node.sessionId} focused={tab.focused === node.id} visible={visible} />;
  }
  return <Split node={node} tab={tab} visible={visible} />;
}

function Split({ node, tab, visible }: { node: Extract<PaneNode, { kind: "split" }>; tab: Tab; visible: boolean }) {
  const app = useApp();
  const box = useRef<HTMLDivElement>(null);
  const row = node.direction === "row";

  const startDrag = (e: React.PointerEvent) => {
    e.preventDefault();
    const el = box.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const move = (ev: PointerEvent) => {
      const ratio = row ? (ev.clientX - rect.left) / rect.width : (ev.clientY - rect.top) / rect.height;
      app.setRatio(tab.id, node.id, ratio);
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };

  const onKey = (e: React.KeyboardEvent) => {
    const step = e.shiftKey ? 0.1 : 0.02;
    if ((row && e.key === "ArrowLeft") || (!row && e.key === "ArrowUp")) app.setRatio(tab.id, node.id, node.ratio - step);
    if ((row && e.key === "ArrowRight") || (!row && e.key === "ArrowDown")) app.setRatio(tab.id, node.id, node.ratio + step);
  };

  const pct = `${node.ratio * 100}%`;
  return (
    <div ref={box} className={`flex h-full w-full ${row ? "flex-row" : "flex-col"}`}>
      <div style={{ flexBasis: pct }} className="min-h-0 min-w-0 shrink grow-0 overflow-hidden">
        <Node node={node.first} tab={tab} visible={visible} />
      </div>
      <div
        role="separator"
        aria-orientation={row ? "vertical" : "horizontal"}
        aria-valuenow={Math.round(node.ratio * 100)}
        aria-valuemin={10}
        aria-valuemax={90}
        aria-label="Resize panes"
        tabIndex={0}
        className={`tq-divider ${row ? "tq-divider-v" : "tq-divider-h"}`}
        onPointerDown={startDrag}
        onKeyDown={onKey}
      />
      <div className="min-h-0 min-w-0 flex-1 overflow-hidden">
        <Node node={node.second} tab={tab} visible={visible} />
      </div>
    </div>
  );
}
