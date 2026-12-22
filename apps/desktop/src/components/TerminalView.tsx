import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import "@xterm/xterm/css/xterm.css";
import { useApp } from "../state/app";
import { errorMessage } from "../lib/backend";
import { darkTerminal, FONT_FAMILY, lightTerminal } from "../lib/theme";
import { isLive } from "../lib/types";
import { clipboardAction } from "../lib/clipboardKeys";
import { STATE_LABEL } from "../lib/format";

interface Props {
  tabId: string;
  paneId: string;
  sessionId: string;
  focused: boolean;
  visible: boolean;
}

/**
 * One terminal pane. Everything shown here comes from the session's real
 * process through the daemon; the component never writes text of its own
 * into the terminal.
 */
export function TerminalView({ tabId, paneId, sessionId, focused, visible }: Props) {
  const app = useApp();
  const host = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const fit = useRef<FitAddon | null>(null);
  const search = useRef<SearchAddon | null>(null);
  const [attachError, setAttachError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const session = app.sessions.find((s) => s.id === sessionId);
  const kicked = app.kicked.has(sessionId);
  const searching = app.searchPane === paneId;
  const { backend, hub, epoch, settings, connection, toast } = app;

  // Create the terminal once per pane.
  useEffect(() => {
    const t = new Terminal({
      allowProposedApi: false,
      cursorBlink: true,
      fontFamily: FONT_FAMILY,
      fontSize: settings.fontSize,
      scrollback: 10000,
      theme: settings.theme === "dark" ? darkTerminal : lightTerminal,
      macOptionIsMeta: true,
      // Screen readers get a live region with the terminal's text.
      screenReaderMode: false,
    });
    const f = new FitAddon();
    const s = new SearchAddon();
    t.loadAddon(f);
    t.loadAddon(s);
    // Ctrl or Cmd click on a link copies it. The app does not open
    // browsers on its own; that keeps terminal output from launching things.
    t.loadAddon(
      new WebLinksAddon((ev, uri) => {
        if (!(ev.ctrlKey || ev.metaKey)) return;
        navigator.clipboard
          .writeText(uri)
          .then(() => toast("info", "Link copied to the clipboard."))
          .catch(() => toast("error", "The clipboard is not available."));
      }),
    );
    t.open(host.current!);
    term.current = t;
    fit.current = f;
    search.current = s;

    const isMac = /Mac/i.test(navigator.userAgent);
    t.attachCustomKeyEventHandler((ev) => {
      if (ev.type !== "keydown") return true;
      const mod = ev.ctrlKey && ev.shiftKey;
      const action = clipboardAction(ev, t.hasSelection(), isMac);
      if (action === "paste-native") return false;
      if (action === "copy-native") {
        // Clear after the web view has copied, so the next Ctrl+C interrupts.
        setTimeout(() => t.clearSelection());
        return false;
      }
      if (action === "copy") {
        ev.preventDefault();
        const sel = t.getSelection();
        if (sel) navigator.clipboard.writeText(sel).catch(() => toast("error", "The clipboard is not available."));
        return false;
      }
      if (action === "paste") {
        ev.preventDefault();
        navigator.clipboard
          .readText()
          .then((text) => text && t.paste(text))
          .catch(() => toast("error", "The clipboard is not available. Try your system paste shortcut."));
        return false;
      }
      // App shortcuts are handled by the window, not sent to the shell.
      if (mod && ["KeyT", "KeyW", "KeyD", "KeyE", "KeyP", "KeyF", "KeyR", "KeyB", "KeyI", "BracketLeft", "BracketRight", "Equal", "Minus"].includes(ev.code))
        return false;
      if (ev.ctrlKey && ev.code === "Tab") return false;
      return true;
    });
    return () => {
      t.dispose();
      term.current = null;
    };
    // The terminal lives as long as the pane; settings changes are applied below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const t = term.current;
    if (!t) return;
    t.options.theme = settings.theme === "dark" ? darkTerminal : lightTerminal;
    t.options.fontSize = settings.fontSize;
    fit.current?.fit();
  }, [settings.theme, settings.fontSize]);

  // Attach to the session and forward keystrokes.
  useEffect(() => {
    const t = term.current;
    if (!t || connection !== "connected" || kicked) return;
    let stop: (() => void) | undefined;
    let cancelled = false;
    t.reset();
    setAttachError(null);
    hub
      .subscribe(sessionId, (bytes) => t.write(bytes))
      .then((un) => {
        if (cancelled) un();
        else stop = un;
      })
      .catch((e) => setAttachError(errorMessage(e)));
    const sub = t.onData((data) => {
      backend.input(sessionId, data).catch((e) => setAttachError(errorMessage(e)));
    });
    return () => {
      cancelled = true;
      sub.dispose();
      stop?.();
    };
  }, [sessionId, epoch, connection, kicked, hub, backend]);

  // Keep the pty size in step with the pane.
  useEffect(() => {
    const el = host.current;
    const t = term.current;
    if (!el || !t) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let last = "";
    const ro = new ResizeObserver(() => {
      if (!el.clientWidth || !el.clientHeight) return;
      fit.current?.fit();
      clearTimeout(timer);
      timer = setTimeout(() => {
        const key = `${t.cols}x${t.rows}`;
        if (key === last || connection !== "connected") return;
        last = key;
        backend.call({ op: "resize", session_id: sessionId, cols: t.cols, rows: t.rows }).catch(() => {});
      }, 80);
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      clearTimeout(timer);
    };
  }, [sessionId, backend, connection]);

  useEffect(() => {
    if (focused && visible && !searching) term.current?.focus();
  }, [focused, visible, searching]);

  useEffect(() => {
    if (visible) requestAnimationFrame(() => fit.current?.fit());
  }, [visible]);

  const runSearch = (forward: boolean) => {
    if (!query) return;
    const opts = { caseSensitive: false, decorations: { matchOverviewRuler: "#2dd4bf", activeMatchColorOverviewRuler: "#34d399" } };
    if (forward) search.current?.findNext(query, opts);
    else search.current?.findPrevious(query, opts);
  };

  const ended = session && !isLive(session.state);

  return (
    <div
      className={`tq-pane relative flex h-full w-full flex-col ${focused ? "tq-pane-focused" : ""}`}
      data-testid="terminal-pane"
      data-session={sessionId}
      onMouseDown={() => app.focusPane(tabId, paneId)}
    >
      {searching && (
        <div className="tq-searchbar" role="search">
          <input
            autoFocus
            aria-label="Find in terminal"
            placeholder="Find in scrollback"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") runSearch(!e.shiftKey);
              if (e.key === "Escape") {
                search.current?.clearDecorations();
                app.setSearchPane(null);
              }
            }}
          />
          <button className="tq-btn-ghost" onClick={() => runSearch(false)} aria-label="Previous match">
            ↑
          </button>
          <button className="tq-btn-ghost" onClick={() => runSearch(true)} aria-label="Next match">
            ↓
          </button>
          <button
            className="tq-btn-ghost"
            onClick={() => {
              search.current?.clearDecorations();
              app.setSearchPane(null);
            }}
            aria-label="Close search"
          >
            ✕
          </button>
        </div>
      )}
      <div ref={host} className="tq-term min-h-0 flex-1" />
      {(attachError || kicked || ended || !session) && (
        <div className="tq-pane-banner" role="status">
          {kicked ? (
            <>
              <span>Another client detached every viewer of this session. It is still running.</span>
              <button className="tq-btn" onClick={() => app.reattach(sessionId)}>
                Reattach
              </button>
            </>
          ) : attachError ? (
            <>
              <span>Not attached: {attachError}</span>
              <button className="tq-btn" onClick={() => app.reattach(sessionId)}>
                Retry
              </button>
            </>
          ) : !session ? (
            <>
              <span>This session no longer exists in the daemon.</span>
              <button className="tq-btn" onClick={() => app.closePane(tabId, paneId)}>
                Close pane
              </button>
            </>
          ) : (
            <>
              <span>
                {STATE_LABEL[session.state]}
                {session.exit_code !== null ? ` with exit code ${session.exit_code}` : ""}. This is the saved output, not a live shell.
              </span>
              {session.kind.type === "local" && (
                <button className="tq-btn" onClick={() => app.restartSession(sessionId)}>
                  Start again
                </button>
              )}
              <button className="tq-btn-ghost" onClick={() => app.closePane(tabId, paneId)}>
                Close pane
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
}
