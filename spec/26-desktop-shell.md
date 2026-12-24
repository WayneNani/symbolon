# 26 Webview shell of the desktop app (OI-78)

Draft 1. The desktop app (AP 2.2, `desktop/`) runs the shared React UI in the system webview through Wails v2. The
UI bundle is embedded and checked at start (`shell.CheckBundle`); the page runs under a strict CSP without network
access (`connect-src 'none'`). Values of items and of the server are rendered by that page, so a flaw in the UI or
in the webview could let **injected script** run in it. This file fixes what such script can reach. Rules are
numbered WV-1…

| Party | Is | May |
|---|---|---|
| Script in the webview | the embedded bundle, or script injected through rendered data despite the CSP | send any IPC message the webview's message handler accepts |
| Wails v2 runtime | the shell's library, trusted | act on its own IPC messages: open URLs in the system browser (`BO:`), quit, control the window, read and write the clipboard (`:wails:Clipboard…`) |
| Go side of the app (`internal/vaultapp`, `desktop/`) | trusted | everything the device can do |

- WV-1 (one bound object): the webview gets exactly one bound object, `vaultapp.Bindings`, whose exported methods are
  the binding surface pinned by its golden test (`internal/vaultapp/testdata/bindings.golden`). Every value a method
  hands out is narrow (one field per call; the secret-releasing calls share the rate limit of OI-170, `CodeQuota`).
- WV-2 (IPC filter, fail closed): the shell blocks Wails's handler of the webview's IPC messages and passes on only
  `runtime:ready`, log (`L…`) and event (`E…`) messages and calls (`C…`) whose name, decoded exactly as Wails decodes
  it, is an exported method of `vaultapp.Bindings` (`desktop/guard_linux.c`, `desktop/guard_darwin.m`,
  `shell.AllowMessage`). Every other runtime message is dropped and logged by kind only. If Wails's handler is not found the filter cannot be installed
  and the app exits instead of running the webview unfiltered (`TestGuardFailsClosed`). Navigation outside
  `wails://wails/` and new windows are refused (`decide-policy`).
- WV-2a (macOS): WKWebView hands messages and navigation to objects of the app. The shell takes the place of Wails's
  object as the navigation delegate, removes every message handler whatever its name, and installs its own: only
  strings from the main frame that `shell.AllowMessage` allows, and the end of a navigation, are passed on to Wails's
  object. Frames and downloads are refused as well, and there is no UI delegate (no new windows, file or permission
  dialogs). One message more than on Linux: `window.print`, which WKWebView lacks, opens the system's print dialog.
- WV-3 (no answer before the filter): the filter is installed on the main thread after Wails created the webview,
  which may be after the page's first script ran. Until it is installed, no binding answers: every method waits for
  the shell's signal (`vaultapp.Config.Ready`, closed when the filter is in place, `symbolonGuardReady`) and fails
  with `unavailable` after 30 s (`TestBindingsWaitForFilter` calls every exported method). So before the filter no
  item, server or other data reaches the page, and no script can be injected through it; what runs before is the
  embedded bundle alone, which uses no runtime message besides the allowed ones. Go-side events (`EventsEmit`) carry
  no data before an unlock, which itself is a binding.
- WV-4 (URLs): the page cannot open a URL (WV-2 drops `BO:`). The app opens a URL in the system browser only from Go:
  an URL of an item by its index, after a user action, if it is an http or https URL with a host (04 IT-8,
  `OpenURL`), and the authorization URL of an IdP login (24 IP-8a). Behind those checks the shell checks again
  (`shell.CheckURL`): an absolute http or https URL with a host and without spaces or control characters; anything
  else is not handed to the system.
- WV-5 (limits): injected script that runs after the filter can still call every bound method while the app is
  unlocked (reveal and copy values within the rate limits, change items). The filter and the gate depend on Wails v2's
  message handler and its Linux and macOS frontends (re-checked with Wails v3, OI-70); they are part of the
  audit scope (5.1).
