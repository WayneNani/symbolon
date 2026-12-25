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

// get_ours returns the text while the clipboard still holds what the app put there, else nil: the app never reads the
// contents of other programs, about which macOS would ask the user.
static NSString *get_ours(NSPasteboard *board) {
	return board.changeCount == ours ? [board stringForType:NSPasteboardTypeString] : nil;
}

// copy_out copies s for Go, with its length: a value may contain NUL.
static void *copy_out(NSString *s, size_t *len) {
	NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
	*len = d.length;
	void *p = malloc(d.length + 1);
	if (d) memcpy(p, d.bytes, d.length);
	return p;
}

static void app_set(const void *text, size_t len) { set_secret(NSPasteboard.generalPasteboard, text, len); }
static void *app_get(size_t *len) {
	@autoreleasepool { return copy_out(get_ours(NSPasteboard.generalPasteboard), len); }
}

// probe copies text to a clipboard of its own and returns "<text the app reads>|<has the hint>|<text the app reads after
// another program copied something>".
static void *probe(const void *text, size_t len, size_t *out) {
	@autoreleasepool {
		NSPasteboard *board = [NSPasteboard pasteboardWithUniqueName];
		set_secret(board, text, len);
		NSString *mine = get_ours(board);
		BOOL hint = [board availableTypeFromArray:@[ @"org.nspasteboard.ConcealedType" ]] != nil;
		[board clearContents];
		[board setString:@"other" forType:NSPasteboardTypeString];
		NSString *seen = [NSString stringWithFormat:@"%@|%d|%@", mine ?: @"", hint, get_ours(board) ?: @""];
		[board releaseGlobally];
		return copy_out(seen, out);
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
func clipboardText(context.Context) (string, error) {
	var n C.size_t
	return goText(C.app_get(&n), &n), nil
}

func goText(p unsafe.Pointer, n *C.size_t) string {
	defer C.free(p)
	return C.GoStringN((*C.char)(p), C.int(*n))
}

// probeClipboard runs probe (platform_darwin_test.go).
func probeClipboard(text string) string {
	var n C.size_t
	return goText(C.probe(unsafe.Pointer(unsafe.StringData(text)), C.size_t(len(text)), &n), &n)
}
