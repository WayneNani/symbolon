package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

func TestUseNonce(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := db.Admin.Exec(ctx, "insert into app.proof_nonces values ($1, now() - interval '1 second')", make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	n := []byte("0123456789abcdef")
	fresh, err := st.UseNonce(ctx, n, time.Now().Add(time.Hour))
	if err != nil || !fresh {
		t.Fatalf("first use: %v %v", fresh, err)
	}
	fresh, err = st.UseNonce(ctx, n, time.Now().Add(time.Hour))
	if err != nil || fresh {
		t.Fatalf("replay: %v %v", fresh, err)
	}
	var expired, capped int
	if err := db.Admin.QueryRow(ctx, `select count(*) filter (where expires_at <= now()),
	    count(*) filter (where expires_at <= now() + interval '2 minutes') from app.proof_nonces`).Scan(&expired, &capped); err != nil {
		t.Fatal(err)
	}
	if expired != 0 || capped != 1 {
		t.Errorf("expired rows left: %d; rows within the 2-minute cap: %d", expired, capped)
	}
	if _, err := st.UseNonce(ctx, []byte("short"), time.Now()); err == nil {
		t.Error("short nonce accepted")
	}
}
