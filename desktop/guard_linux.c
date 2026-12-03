// Webview guard of the desktop app (konzept 9.3, OI-78), installed on the GTK main thread:
//  - navigation only within wails://wails/, no new windows (decide-policy);
//  - IPC messages of the webview pass to the Wails runtime only if Go allows them (shell.AllowMessage): Wails's own
//    handler of "script-message-received::external" is blocked and this filter re-emits the allowed messages to it.
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>

extern int symbolonAllowMessage(char *msg);
extern void symbolonGuardFailed(void);
extern void symbolonGuardReady(void);

static gboolean symbolon_decide(WebKitWebView *view, WebKitPolicyDecision *decision, WebKitPolicyDecisionType type,
                                gpointer data) {
	if (type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
		webkit_policy_decision_ignore(decision);
		return TRUE;
	}
	if (type != WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION) {
		return FALSE;
	}
	WebKitNavigationAction *action =
		webkit_navigation_policy_decision_get_navigation_action(WEBKIT_NAVIGATION_POLICY_DECISION(decision));
	const gchar *uri = webkit_uri_request_get_uri(webkit_navigation_action_get_request(action));
	if (uri != NULL && g_str_has_prefix(uri, "wails://wails/")) {
		return FALSE;
	}
	webkit_policy_decision_ignore(decision);
	return TRUE;
}

static gboolean symbolon_reemitting = FALSE;

static void symbolon_filter(WebKitUserContentManager *manager, WebKitJavascriptResult *result, gpointer data) {
	if (symbolon_reemitting) {
		return; // the re-emission below: Wails's handler gets it
	}
	gulong wails = (gulong)GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(manager), "symbolon-wails-handler"));
	char *msg = jsc_value_to_string(webkit_javascript_result_get_js_value(result));
	int allowed = symbolonAllowMessage(msg);
	g_free(msg);
	if (!allowed) {
		return;
	}
	symbolon_reemitting = TRUE;
	g_signal_handler_unblock(manager, wails);
	g_signal_emit_by_name(manager, "script-message-received::external", result);
	g_signal_handler_block(manager, wails);
	symbolon_reemitting = FALSE;
}

// symbolon_filter_manager blocks Wails's handler of the IPC messages and puts the filter in its place. It returns 0
// if there is no such handler: then the filter cannot work, and the caller must not let the webview run (fail
// closed: a changed Wails would otherwise pass every message unfiltered). Once the filter is in place it opens the
// gate of the bindings (symbolonGuardReady, spec/26 WV-3): until then no binding answers the page.
static int symbolon_filter_manager(WebKitUserContentManager *manager) {
	guint signal = g_signal_lookup("script-message-received", WEBKIT_TYPE_USER_CONTENT_MANAGER);
	gulong wails = g_signal_handler_find(manager, G_SIGNAL_MATCH_ID | G_SIGNAL_MATCH_DETAIL, signal,
	                                     g_quark_from_static_string("external"), NULL, NULL, NULL);
	if (wails == 0) {
		return 0;
	}
	g_signal_handler_block(manager, wails);
	g_object_set_data(G_OBJECT(manager), "symbolon-wails-handler", GSIZE_TO_POINTER((gsize)wails));
	g_signal_connect(manager, "script-message-received::external", G_CALLBACK(symbolon_filter), NULL);
	symbolonGuardReady();
	return 1;
}

static void symbolon_guard_view(WebKitWebView *view) {
	if (g_object_get_data(G_OBJECT(view), "symbolon-guard") != NULL) {
		return;
	}
	g_object_set_data(G_OBJECT(view), "symbolon-guard", GINT_TO_POINTER(1));
	g_signal_connect(view, "decide-policy", G_CALLBACK(symbolon_decide), NULL);
	if (!symbolon_filter_manager(webkit_web_view_get_user_content_manager(view))) {
		symbolonGuardFailed(); // exits the process
	}
}

static void symbolon_guard(GtkWidget *w) {
	if (WEBKIT_IS_WEB_VIEW(w)) {
		symbolon_guard_view(WEBKIT_WEB_VIEW(w));
		return;
	}
	if (GTK_IS_CONTAINER(w)) {
		GList *children = gtk_container_get_children(GTK_CONTAINER(w));
		for (GList *l = children; l != NULL; l = l->next) {
			symbolon_guard(GTK_WIDGET(l->data));
		}
		g_list_free(children);
	}
}

// Keyboard focus of the app's windows for Auto-Type (spec/25 TY-14): -1 until the windows are watched (then a run
// refuses, fail closed), else 1 while one of them is active. Written on the GTK main thread, read by Go.
static gint symbolon_active = -1;

static void symbolon_active_changed(GObject *obj, GParamSpec *pspec, gpointer data) {
	gint active = 0;
	GList *tops = gtk_window_list_toplevels();
	for (GList *l = tops; l != NULL; l = l->next) {
		if (gtk_window_is_active(GTK_WINDOW(l->data))) {
			active = 1;
		}
	}
	g_list_free(tops);
	g_atomic_int_set(&symbolon_active, active);
}

static void symbolon_watch_focus(GtkWidget *w) {
	if (!GTK_IS_WINDOW(w) || g_object_get_data(G_OBJECT(w), "symbolon-focus") != NULL) {
		return;
	}
	g_object_set_data(G_OBJECT(w), "symbolon-focus", GINT_TO_POINTER(1));
	g_signal_connect(w, "notify::is-active", G_CALLBACK(symbolon_active_changed), NULL);
	symbolon_active_changed(G_OBJECT(w), NULL, NULL);
}

int symbolon_window_active(void) {
	return g_atomic_int_get(&symbolon_active);
}

static gboolean symbolon_guard_all(gpointer data) {
	GList *tops = gtk_window_list_toplevels();
	for (GList *l = tops; l != NULL; l = l->next) {
		symbolon_guard(GTK_WIDGET(l->data));
		symbolon_watch_focus(GTK_WIDGET(l->data));
	}
	g_list_free(tops);
	return G_SOURCE_REMOVE;
}

void symbolon_install_guard(void) {
	g_idle_add(symbolon_guard_all, NULL);
}

static void symbolon_probe_handler(WebKitUserContentManager *manager, WebKitJavascriptResult *result, gpointer data) {
}

// symbolon_probe_filter installs the filter on a fresh content manager without a webview, with or without a handler
// in Wails's place, and returns what symbolon_filter_manager returned and whether that handler ends up blocked
// (tests: guard_linux_test.go).
int symbolon_probe_filter(int with_wails, int *blocked) {
	WebKitUserContentManager *manager = webkit_user_content_manager_new();
	gulong wails = 0;
	if (with_wails) {
		wails = g_signal_connect(manager, "script-message-received::external", G_CALLBACK(symbolon_probe_handler),
		                         NULL);
	}
	int ok = symbolon_filter_manager(manager);
	*blocked = 0;
	if (wails != 0) {
		// a blocked handler is not found among the unblocked ones
		guint signal = g_signal_lookup("script-message-received", WEBKIT_TYPE_USER_CONTENT_MANAGER);
		*blocked = g_signal_handler_find(manager, G_SIGNAL_MATCH_ID | G_SIGNAL_MATCH_FUNC | G_SIGNAL_MATCH_UNBLOCKED,
		                                 signal, 0, NULL, symbolon_probe_handler, NULL) == 0;
	}
	g_object_unref(manager);
	return ok;
}
