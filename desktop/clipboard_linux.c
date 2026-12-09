// Clipboard of the desktop app (spec/07 KS-5): a copied value is offered as text and, as a second target, with the
// password-manager hint `x-kde-passwordManagerHint` = "secret", so that clipboard managers and histories (Klipper,
// CopyQ, GPaste, cliphist and others that honour it) do not record it. Unlike gtk_clipboard_set_text (Wails), the
// value goes to CLIPBOARD only, not to the PRIMARY selection (middle click), and the app never asks a clipboard
// manager to store it (no gtk_clipboard_set_can_store).
#include <gtk/gtk.h>
#include <string.h>

#define SYMBOLON_INFO_TEXT 0
#define SYMBOLON_INFO_HINT 1

static const char symbolon_hint_target[] = "x-kde-passwordManagerHint";
static const char symbolon_hint_value[] = "secret";

// The value of one ownership: owned by GTK from gtk_clipboard_set_with_data until its clear callback.
typedef struct {
	gchar *text;
	gsize len;
} symbolon_clip;

static void symbolon_clip_free(symbolon_clip *c) {
	memset(c->text, 0, c->len);
	g_free(c->text);
	g_free(c);
}

static void symbolon_clip_get(GtkClipboard *cb, GtkSelectionData *sd, guint info, gpointer data) {
	symbolon_clip *c = data;
	if (info == SYMBOLON_INFO_HINT) {
		gtk_selection_data_set(sd, gtk_selection_data_get_target(sd), 8, (const guchar *)symbolon_hint_value,
		                       (gint)strlen(symbolon_hint_value));
		return;
	}
	gtk_selection_data_set_text(sd, c->text, (gint)c->len);
}

// Called by GTK when another owner takes the clipboard or the app replaces or clears it.
static void symbolon_clip_clear(GtkClipboard *cb, gpointer data) {
	symbolon_clip_free(data);
}

// symbolon_clipboard_targets builds the target list: the text targets of GTK and the hint.
GtkTargetEntry *symbolon_clipboard_targets(gint *n) {
	GtkTargetList *list = gtk_target_list_new(NULL, 0);
	gtk_target_list_add_text_targets(list, SYMBOLON_INFO_TEXT);
	gtk_target_list_add(list, gdk_atom_intern_static_string(symbolon_hint_target), 0, SYMBOLON_INFO_HINT);
	GtkTargetEntry *targets = gtk_target_table_new_from_list(list, n);
	gtk_target_list_unref(list);
	return targets;
}

static gboolean symbolon_clipboard_apply(gpointer data) {
	symbolon_clip *c = data;
	gint n = 0;
	GtkTargetEntry *targets = symbolon_clipboard_targets(&n);
	GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
	if (!gtk_clipboard_set_with_data(cb, targets, (guint)n, symbolon_clip_get, symbolon_clip_clear, c)) {
		symbolon_clip_free(c); // GTK did not take the value: no clear callback will come
	}
	gtk_target_table_free(targets, n);
	return G_SOURCE_REMOVE;
}

// symbolon_clipboard_set copies text (len bytes, not NUL-terminated) and sets it on the GTK main thread. The caller
// may wipe and free text right after the call.
void symbolon_clipboard_set(const char *text, size_t len) {
	symbolon_clip *c = g_new0(symbolon_clip, 1);
	c->text = g_malloc(len + 1);
	memcpy(c->text, text, len);
	c->text[len] = '\0';
	c->len = len;
	g_idle_add(symbolon_clipboard_apply, c);
}

// symbolon_clipboard_pump runs the pending main-loop work of the calling thread (tests without gtk_main).
void symbolon_clipboard_pump(void) {
	while (g_main_context_iteration(NULL, FALSE)) {
	}
}

// symbolon_clipboard_probe (tests): initialises GTK on the calling thread (0 without a display), runs the pending
// clipboard work and reads back what other programs see: the text, whether the hint target is offered and its
// value, and the PRIMARY selection. The returned strings are g_free'd by the caller (NULL if absent).
int symbolon_clipboard_probe(char **text, char **hint, char **primary) {
	if (!gtk_init_check(NULL, NULL)) {
		return 0;
	}
	symbolon_clipboard_pump();
	GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
	*text = gtk_clipboard_wait_for_text(cb);
	*hint = NULL;
	GtkSelectionData *sd = gtk_clipboard_wait_for_contents(cb, gdk_atom_intern_static_string(symbolon_hint_target));
	if (sd != NULL) {
		gint len = 0;
		const guchar *d = gtk_selection_data_get_data_with_length(sd, &len);
		if (d != NULL && len >= 0) {
			*hint = g_strndup((const gchar *)d, (gsize)len);
		}
		gtk_selection_data_free(sd);
	}
	*primary = gtk_clipboard_wait_for_text(gtk_clipboard_get(GDK_SELECTION_PRIMARY));
	return 1;
}
