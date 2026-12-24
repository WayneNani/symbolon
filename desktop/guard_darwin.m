// Webview guard of the desktop app on macOS (spec/26 WV-2, WV-3; the counterpart of guard_linux.c) and the lock
// events of the system (spec/07 KS-5). Everything here runs on the main thread. ARC (guard_darwin.go).
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

extern int symbolonAllowMessage(char *msg);
extern void symbolonGuardFailed(void);
extern void symbolonGuardReady(void);
extern void symbolonLock(void);

typedef NSObject<WKNavigationDelegate, WKScriptMessageHandler> SymbolonWails;

// SymbolonGuard takes the place of Wails's object as the navigation delegate and as the only message handler of a
// webview. It hands on the two calls Wails needs and nothing else, so a new method in Wails cannot get past it. It
// also gives the page window.print, which WKWebView lacks (the recovery sheet).
@interface SymbolonGuard : NSObject <WKNavigationDelegate, WKScriptMessageHandler>
@property(strong) SymbolonWails *wails;
@end

// symbolon_print opens the print dialog of the system for the page.
static void symbolon_print(WKWebView *view) {
	if (!view.window || view.window.attachedSheet) return;
	NSPrintInfo *info = [NSPrintInfo.sharedPrintInfo copy];
	info.horizontalPagination = NSPrintingPaginationModeFit;
	NSPrintOperation *print = [view printOperationWithPrintInfo:info];
	print.view.frame = view.bounds; // empty otherwise, and the pages too
	[print runOperationModalForWindow:view.window delegate:nil didRunSelector:NULL contextInfo:NULL];
}

@implementation SymbolonGuard

// Navigation only of the main frame and within wails://wails/: no new windows, no frames, no downloads.
- (void)webView:(WKWebView *)view
    decidePolicyForNavigationAction:(WKNavigationAction *)action
                    decisionHandler:(void (^)(WKNavigationActionPolicy))decide {
	BOOL ok = action.targetFrame.isMainFrame && !action.shouldPerformDownload &&
	          [action.request.URL.absoluteString hasPrefix:@"wails://wails/"];
	decide(ok ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}

- (void)webView:(WKWebView *)view didFinishNavigation:(WKNavigation *)navigation {
	[self.wails webView:view didFinishNavigation:navigation];
}

- (void)userContentController:(WKUserContentController *)manager didReceiveScriptMessage:(WKScriptMessage *)message {
	if (!message.frameInfo.isMainFrame || ![message.body isKindOfClass:NSString.class]) return;
	if ([message.name isEqualToString:@"print"]) {
		symbolon_print(message.webView);
		return;
	}
	// NULL for a string without a UTF-8 form: Go sees "" and refuses it.
	if (symbolonAllowMessage((char *)[message.body UTF8String])) {
		[self.wails userContentController:manager didReceiveScriptMessage:message];
	}
}

@end

// symbolon_guard_view puts the guard in the place of Wails's object. It returns 0 if that object is not found where
// this version of Wails has it: then the caller must not let the webview run (fail closed). All message handlers are
// removed, whatever their name, and the UI delegate as well (new windows, file and permission dialogs).
static int symbolon_guard_view(WKWebView *view) {
	id wails = view.navigationDelegate;
	if ([wails isKindOfClass:SymbolonGuard.class]) return 1;
	if (![wails respondsToSelector:@selector(userContentController:didReceiveScriptMessage:)] ||
	    ![wails respondsToSelector:@selector(webView:didFinishNavigation:)]) {
		return 0;
	}
	SymbolonGuard *guard = [SymbolonGuard new];
	guard.wails = wails;
	WKUserContentController *manager = view.configuration.userContentController;
	[manager removeAllScriptMessageHandlers];
	[manager addScriptMessageHandler:guard name:@"external"]; // keeps the guard alive
	[manager addScriptMessageHandler:guard name:@"print"];
	// For the next page and for the one that may be loaded already.
	NSString *js = @"window.print = () => window.webkit.messageHandlers.print.postMessage('')";
	[manager addUserScript:[[WKUserScript alloc] initWithSource:js
	                                              injectionTime:WKUserScriptInjectionTimeAtDocumentStart
	                                           forMainFrameOnly:YES]];
	[view evaluateJavaScript:js completionHandler:nil];
	view.navigationDelegate = guard;
	view.UIDelegate = nil;
	symbolonGuardReady();
	return 1;
}

static WKWebView *symbolon_find_view(NSView *v) {
	if ([v isKindOfClass:WKWebView.class]) return (WKWebView *)v;
	for (NSView *sub in v.subviews) {
		WKWebView *found = symbolon_find_view(sub);
		if (found) return found;
	}
	return nil;
}

// symbolon_install_guard guards the webview of every window; Wails created them before OnStartup.
void symbolon_install_guard(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		int guarded = 0;
		for (NSWindow *w in NSApp.windows) {
			WKWebView *view = symbolon_find_view(w.contentView);
			if (!view) continue;
			if (!symbolon_guard_view(view)) symbolonGuardFailed(); // exits the process
			guarded = 1;
		}
		if (!guarded) symbolonGuardFailed();
	});
}

// SymbolonLock receives the lock events. The system waits for the return of a sleep notification, so that the app is
// locked before the memory may be written to the disk.
@interface SymbolonLock : NSObject
@end

@implementation SymbolonLock
- (void)lock:(NSNotification *)n {
	symbolonLock();
}
@end

static NSString *screen_locked = @"com.apple.screenIsLocked";

void symbolon_watch_lock(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		static SymbolonLock *lock;
		if (lock) return;
		lock = [SymbolonLock new];
		// Delivered at once, also while the app is in the background.
		[NSDistributedNotificationCenter.defaultCenter addObserver:lock
		                                                  selector:@selector(lock:)
		                                                      name:screen_locked
		                                                    object:nil
		                                        suspensionBehavior:NSNotificationSuspensionBehaviorDeliverImmediately];
		NSNotificationCenter *ws = NSWorkspace.sharedWorkspace.notificationCenter;
		for (NSNotificationName name in @[ NSWorkspaceWillSleepNotification, NSWorkspaceSessionDidResignActiveNotification ]) {
			[ws addObserver:lock selector:@selector(lock:) name:name object:nil];
		}
	});
}

// symbolon_probe_lock watches and sends one of the events (tests). The screen lock gets another name, since every program
// on the Mac hears it.
void symbolon_probe_lock(int event) {
	dispatch_sync(dispatch_get_main_queue(), ^{
		screen_locked = @"space.symbolon.test.screenIsLocked";
	});
	symbolon_watch_lock();
	dispatch_async(dispatch_get_main_queue(), ^{
		if (event == 0) {
			[NSDistributedNotificationCenter.defaultCenter postNotificationName:screen_locked object:nil
			                                                          userInfo:nil deliverImmediately:YES];
			return;
		}
		NSNotificationName name = event == 1 ? NSWorkspaceWillSleepNotification : NSWorkspaceSessionDidResignActiveNotification;
		[NSWorkspace.sharedWorkspace.notificationCenter postNotificationName:name object:nil];
	});
}

// SymbolonProbe stands in for Wails's object in the tests (guard_test.go) and serves an empty page.
@interface SymbolonProbe : NSObject <WKNavigationDelegate, WKScriptMessageHandler, WKURLSchemeHandler>
@property(strong) NSMutableString *seen;
@property(strong) dispatch_semaphore_t loaded;
@end

@implementation SymbolonProbe
- (void)webView:(WKWebView *)view didFinishNavigation:(WKNavigation *)navigation {
	dispatch_semaphore_signal(self.loaded);
}
- (void)userContentController:(WKUserContentController *)manager didReceiveScriptMessage:(WKScriptMessage *)message {
	[self.seen appendFormat:@"%@\n", message.body];
}
- (void)webView:(WKWebView *)view startURLSchemeTask:(id<WKURLSchemeTask>)task {
	NSData *page = [@"<!doctype html><title>probe</title>" dataUsingEncoding:NSUTF8StringEncoding];
	[task didReceiveResponse:[[NSURLResponse alloc] initWithURL:task.request.URL MIMEType:@"text/html"
	                                      expectedContentLength:(NSInteger)page.length textEncodingName:@"utf-8"]];
	[task didReceiveData:page];
	[task didFinish];
}
- (void)webView:(WKWebView *)view stopURLSchemeTask:(id<WKURLSchemeTask>)task {
}
@end

static WKWebView *probe_view;
static SymbolonProbe *probe;

// symbolon_probe_guard guards a webview without a window, with or without an object in Wails's place, and returns what
// symbolon_guard_view returned. Not on the main thread, which must run its loop (symbolon_main_loop).
int symbolon_probe_guard(int with_wails) {
	__block int ok = 0;
	dispatch_sync(dispatch_get_main_queue(), ^{
		probe = [SymbolonProbe new];
		probe.seen = [NSMutableString new];
		probe.loaded = dispatch_semaphore_create(0);
		WKWebViewConfiguration *config = [WKWebViewConfiguration new];
		[config setURLSchemeHandler:probe forURLScheme:@"wails"];
		if (with_wails) {
			[config.userContentController addScriptMessageHandler:probe name:@"external"];
			[config.userContentController addScriptMessageHandler:probe name:@"renamed"];
		}
		probe_view = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, 100, 100) configuration:config];
		if (with_wails) probe_view.navigationDelegate = probe;
		ok = symbolon_guard_view(probe_view);
	});
	return ok;
}

// symbolon_probe_load loads url and waits up to 5 s for the end of the navigation; 0 if there
// was none.
int symbolon_probe_load(const char *url) {
	NSURL *u = [NSURL URLWithString:@(url)];
	dispatch_async(dispatch_get_main_queue(), ^{
		[probe_view loadRequest:[NSURLRequest requestWithURL:u]];
	});
	return dispatch_semaphore_wait(probe.loaded, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0;
}

// symbolon_probe_run runs js in the page, waits for its end and wait_ms more, and returns the messages that reached
// the object in Wails's place, one per line, and the URL of the page (strdup).
char *symbolon_probe_run(const char *js, int wait_ms) {
	NSString *code = @(js);
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	dispatch_async(dispatch_get_main_queue(), ^{
		[probe_view evaluateJavaScript:code completionHandler:^(id value, NSError *err) {
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, wait_ms * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
				dispatch_semaphore_signal(done);
			});
		}];
	});
	dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
	__block char *out;
	dispatch_sync(dispatch_get_main_queue(), ^{
		out = strdup([probe.seen stringByAppendingString:probe_view.URL.absoluteString].UTF8String);
	});
	return out;
}

void symbolon_main_loop(void) { CFRunLoopRun(); }
