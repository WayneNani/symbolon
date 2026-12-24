package main

/*
#cgo CFLAGS: -x objective-c
#import <Cocoa/Cocoa.h>

static NSInteger ours = -1; // change count of the last value the app copied

// set_secret replaces the clipboard: with the hint for clipboard histories that the value is secret (nspasteboard.org)
// and for this Mac only (no Universal Clipboard). An empty text leaves the clipboard empty.
static void set_secret(NSPasteboard *board, const void *text, size_t len) {
	@autoreleasepool {
		NSString *s = len ? [[NSString alloc] initWithBytes:text length:len encoding:NSUTF8StringEncoding] : nil;
		ours = [board prepareForNewContentsWithOptions:NSPasteboardContentsCurrentHostOnly];
		if (!s) return;
		NSPasteboardItem *item = [NSPasteboardItem new];
		[item setString:s forType:NSPasteboardTypeString];
		[item setString:@"" forType:@"org.nspasteboard.ConcealedType"];
		[board writeObjects:@[ item ]];
	}
}

// get_ours returns the text while the clipboard still holds what the app put there, else NULL: the app never reads the
// contents of other programs, about which macOS would ask the user.
static char *get_ours(NSPasteboard *board) {
	@autoreleasepool {
		if (board.changeCount != ours) return NULL;
		const char *s = [board stringForType:NSPasteboardTypeString].UTF8String;
		return s ? strdup(s) : NULL;
	}
}

static void app_set(const void *text, size_t len) { set_secret(NSPasteboard.generalPasteboard, text, len); }
static char *app_get(void) { return get_ours(NSPasteboard.generalPasteboard); }

// probe copies text to a clipboard of its own and returns "<text the app reads>|<has the hint>|<text the app reads after
// another program copied something>".
static char *probe(const void *text, size_t len) {
	@autoreleasepool {
		NSPasteboard *board = [NSPasteboard pasteboardWithUniqueName];
		set_secret(board, text, len);
		char *mine = get_ours(board);
		BOOL hint = [board availableTypeFromArray:@[ @"org.nspasteboard.ConcealedType" ]] != nil;
		[board clearContents];
		[board setString:@"other" forType:NSPasteboardTypeString];
		char *other = get_ours(board);
		NSString *seen = [NSString stringWithFormat:@"%@|%d|%s", mine ? @(mine) : @"", hint, other ? other : ""];
		char *out = strdup(seen.UTF8String);
		free(mine);
		free(other);
		[board releaseGlobally];
		return out;
	}
}
*/
import "C"

import (
	"context"
	"unsafe"
)

// setSecretText puts text on the clipboard as a secret (spec/07 KS-5).
func setSecretText(text string) {
	C.app_set(unsafe.Pointer(unsafe.StringData(text)), C.size_t(len(text)))
}

// clipboardText returns the value the app copied, or "" once the clipboard holds something else.
func clipboardText(context.Context) (string, error) { return goText(C.app_get()), nil }

func goText(s *C.char) string {
	defer C.free(unsafe.Pointer(s))
	return C.GoString(s)
}

// probeClipboard runs probe (clipboard_darwin_test.go).
func probeClipboard(text string) string {
	return goText(C.probe(unsafe.Pointer(unsafe.StringData(text)), C.size_t(len(text))))
}
