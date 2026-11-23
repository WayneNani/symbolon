package main

/*
#cgo linux pkg-config: gtk+-3.0 webkit2gtk-4.1
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>

// symbolon_decide allows navigation only within the app's own origin wails://wails/ and refuses new windows
// (konzept 9.3: navigation to outside is blocked). Links to sites open through openUrl in the system browser.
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

static void symbolon_guard(GtkWidget *w) {
	if (WEBKIT_IS_WEB_VIEW(w)) {
		if (g_object_get_data(G_OBJECT(w), "symbolon-guard") == NULL) {
			g_signal_connect(w, "decide-policy", G_CALLBACK(symbolon_decide), NULL);
			g_object_set_data(G_OBJECT(w), "symbolon-guard", GINT_TO_POINTER(1));
		}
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

static gboolean symbolon_guard_all(gpointer data) {
	GList *tops = gtk_window_list_toplevels();
	for (GList *l = tops; l != NULL; l = l->next) {
		symbolon_guard(GTK_WIDGET(l->data));
	}
	g_list_free(tops);
	return G_SOURCE_REMOVE;
}

static void symbolon_block_navigation(void) {
	g_idle_add(symbolon_guard_all, NULL);
}
*/
import "C"

// blockNavigation installs the navigation guard on every webview, on the GTK main thread.
func blockNavigation() { C.symbolon_block_navigation() }
