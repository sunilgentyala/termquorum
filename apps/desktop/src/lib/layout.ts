// Pane layout for one tab: a binary tree of splits whose leaves show sessions.

export type Direction = "row" | "column";

export type PaneNode =
  | { kind: "leaf"; id: string; sessionId: string }
  | { kind: "split"; id: string; direction: Direction; ratio: number; first: PaneNode; second: PaneNode };

export interface Tab {
  id: string;
  title: string;
  /** True once the user renamed the tab; then it no longer follows the session name. */
  customTitle: boolean;
  root: PaneNode;
  focused: string;
}

let seq = 0;
export const newId = (prefix: string) => `${prefix}-${Date.now().toString(36)}-${(++seq).toString(36)}`;

export function leaf(sessionId: string): PaneNode {
  return { kind: "leaf", id: newId("pane"), sessionId };
}

export function newTab(sessionId: string, title: string): Tab {
  const root = leaf(sessionId);
  return { id: newId("tab"), title, customTitle: false, root, focused: root.id };
}

export function leaves(node: PaneNode): Extract<PaneNode, { kind: "leaf" }>[] {
  return node.kind === "leaf" ? [node] : [...leaves(node.first), ...leaves(node.second)];
}

export function findLeaf(node: PaneNode, paneId: string): Extract<PaneNode, { kind: "leaf" }> | undefined {
  return leaves(node).find((l) => l.id === paneId);
}

/** Replace the leaf `paneId` with a split holding it and a new leaf. Returns the new tree and the new pane id. */
export function split(root: PaneNode, paneId: string, direction: Direction, sessionId: string): { root: PaneNode; paneId: string } {
  const created = leaf(sessionId);
  const walk = (n: PaneNode): PaneNode => {
    if (n.kind === "leaf") {
      return n.id === paneId ? { kind: "split", id: newId("split"), direction, ratio: 0.5, first: n, second: created } : n;
    }
    return { ...n, first: walk(n.first), second: walk(n.second) };
  };
  return { root: walk(root), paneId: created.id };
}

/** Remove a leaf. Its sibling takes the parent's place. Returns null when the tree becomes empty. */
export function close(root: PaneNode, paneId: string): PaneNode | null {
  if (root.kind === "leaf") return root.id === paneId ? null : root;
  const walk = (n: PaneNode): PaneNode | null => {
    if (n.kind === "leaf") return n.id === paneId ? null : n;
    const a = walk(n.first);
    const b = walk(n.second);
    if (a === null) return b;
    if (b === null) return a;
    return { ...n, first: a, second: b };
  };
  return walk(root);
}

export function setRatio(root: PaneNode, splitId: string, ratio: number): PaneNode {
  const r = Math.min(0.9, Math.max(0.1, ratio));
  const walk = (n: PaneNode): PaneNode => {
    if (n.kind === "leaf") return n;
    if (n.id === splitId) return { ...n, ratio: r };
    return { ...n, first: walk(n.first), second: walk(n.second) };
  };
  return walk(root);
}

/** Point every leaf showing `from` at `to` (used when a session is replaced by a restart). */
export function replaceSession(root: PaneNode, from: string, to: string): PaneNode {
  if (root.kind === "leaf") return root.sessionId === from ? { ...root, sessionId: to } : root;
  return { ...root, first: replaceSession(root.first, from, to), second: replaceSession(root.second, from, to) };
}

/** The pane after (or before) `paneId` in reading order, wrapping around. */
export function neighbor(root: PaneNode, paneId: string, step: 1 | -1): string {
  const ids = leaves(root).map((l) => l.id);
  const i = ids.indexOf(paneId);
  if (i < 0) return ids[0];
  return ids[(i + step + ids.length) % ids.length];
}
