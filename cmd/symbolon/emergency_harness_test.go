package main

import (
	"context"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// EmergencyService methods of memConn with fault injection (counted like every transport call).

func (c memConn) CreateEmergencySetup(ctx context.Context, s sync.EmergencySetup) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	if c.w.setupErr != nil {
		return c.w.setupErr
	}
	return c.Session.CreateEmergencySetup(ctx, s)
}

func (c memConn) DeleteEmergencySetup(ctx context.Context, authority logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.DeleteEmergencySetup(ctx, authority)
}

func (c memConn) ListEmergencyShares(ctx context.Context, owner logs.ID) (sync.EmergencyShareList, error) {
	if err := c.w.hit(); err != nil {
		return sync.EmergencyShareList{}, err
	}
	l, err := c.Session.ListEmergencyShares(ctx, owner)
	l.Truncated = c.w.emergencyCut
	return l, err
}

func (c memConn) CreateEmergencyRequest(ctx context.Context, id, owner, authority logs.ID, request []byte) (uint64, error) {
	if err := c.w.hit(); err != nil {
		return 0, err
	}
	return c.Session.CreateEmergencyRequest(ctx, id, owner, authority, request)
}

func (c memConn) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	if err := c.w.hit(); err != nil {
		return sync.EmergencyRequestList{}, err
	}
	l, err := c.Session.ListEmergencyRequests(ctx)
	if c.w.emergencyTamper != nil {
		l = c.w.emergencyTamper(l)
	}
	return l, err
}

func (c memConn) VetoEmergencyRequest(ctx context.Context, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.VetoEmergencyRequest(ctx, id)
}

func (c memConn) PutEmergencyRelease(ctx context.Context, id logs.ID, envelope []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutEmergencyRelease(ctx, id, envelope)
}

func (c memConn) ListEmergencyReleases(ctx context.Context, id logs.ID) ([]sync.EmergencyRelease, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.ListEmergencyReleases(ctx, id)
}
