package main

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// notifier shows notifications through the notification center. ctx is Wails's, set once the user allowed them.
type notifier struct {
	ctx atomic.Pointer[context.Context]
}

// start asks for the permission (macOS does so once) and calls open for every click. An app outside a bundle has no
// notifications.
func (n *notifier) start(ctx context.Context, open func()) {
	err := runtime.InitializeNotifications(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: notifications:", err)
		return
	}
	runtime.OnNotificationResponse(ctx, func(runtime.NotificationResult) { open() })
	if ok, err := runtime.RequestNotificationAuthorization(ctx); ok && err == nil {
		n.ctx.Store(&ctx)
	}
}

func (n *notifier) show(id, text string) {
	if ctx := n.ctx.Load(); ctx != nil {
		_ = runtime.SendNotification(*ctx, runtime.NotificationOptions{ID: id, Title: "Symbolon", Body: text})
	}
}

func (n *notifier) withdraw(id string) {
	if ctx := n.ctx.Load(); ctx != nil {
		_ = runtime.RemoveDeliveredNotification(*ctx, id)
	}
}

// windowFocused: macOS itself shows no banner of the app in front, so nothing needs to be held back here.
func windowFocused() bool { return false }

// stepBack hides the app: macOS then activates the app that was in front before. A minimised window would leave this one
// active.
func stepBack(ctx context.Context) { runtime.Hide(ctx) }
