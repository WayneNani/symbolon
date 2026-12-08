package logs

// Temporary grants, access requests and break-glass in the vault log (spec/15, 03 VL-9): the rules of the grant keys
// until and request (TG-1, TG-2, AR-7) and the entry types breakglass and end-breakglass (BG-1, BG-2). Verifiers
// never compare until with a clock (TG-4, EN-5); what expiry changes is client behaviour.

// Limits of spec/15.
const (
	// MaxGrantLifetime bounds until − time of a temporary grant (TG-1: 365 days).
	MaxGrantLifetime = 365 * 24 * 3600
	// MaxBreakGlassWait bounds the waiting period of a break-glass setup (BG-1: 3 days).
	MaxBreakGlassWait = 3 * 24 * 3600
	// MinBreakGlassDuration and MaxBreakGlassDuration bound the lifetime of a break-glass release (BG-1: 15
	// minutes to 7 days).
	MinBreakGlassDuration = 15 * 60
	MaxBreakGlassDuration = 7 * 24 * 3600
	// MaxBreakGlassSetups bounds the active setups of a vault (BG-1).
	MaxBreakGlassSetups = 16
)

// BreakGlassBody is the body of breakglass (15 BG-1).
type BreakGlassBody struct {
	Responder AccountRef `cbor:"responder"`
	Role      Role       `cbor:"role"`
	Wait      uint64     `cbor:"wait"`
	Duration  uint64     `cbor:"duration"`
}

// EndBreakGlassBody is the body of end-breakglass (15 BG-2).
type EndBreakGlassBody struct {
	Responder ID `cbor:"responder"`
}

// BreakGlass is a break-glass setup of a vault log: its body, the seq and time of the breakglass entry and the seq
// of the entry that ended it (end-breakglass, or a grant to the responder; 0 while active). A request filed before
// Time belongs to an earlier setup (15 BG-3).
type BreakGlass struct {
	BreakGlassBody
	Seq  uint64
	Time uint64
	End  uint64
}

// activeAt reports whether the setup is active in the state after entry s.
func (b *BreakGlass) activeAt(s uint64) bool {
	if b.Seq > s {
		return false
	}
	if b.End == 0 {
		return true
	}
	return b.End > s
}

// checkTemporary checks TG-1 and AR-7 for a grant: until only for an account principal with role read or write and
// time < until ≤ time + MaxGrantLifetime; a request named by no earlier grant.
func (v *VaultLog) checkTemporary(e *Entry, b *GrantBody) error {
	if b.Request != nil {
		if _, used := v.requests[*b.Request]; used {
			return fail("AR-7", e.Seq, ErrMalformed)
		}
	}
	if b.Until == 0 {
		return nil
	}
	if b.Principal.Account == nil {
		return fail("TG-1", e.Seq, ErrMalformed)
	}
	if err := checkTemporaryRole(e, b.Until, b.Role); err != nil {
		return err
	}
	if b.Until <= e.Time {
		return fail("TG-1", e.Seq, ErrMalformed)
	}
	if b.Until > e.Time+MaxGrantLifetime { // a time near 2^64 wraps the bound and is refused
		return fail("TG-1", e.Seq, ErrMalformed)
	}
	return nil
}

// checkTemporaryRole enforces TG-1 and TG-2: a principal with until never holds role admin.
func checkTemporaryRole(e *Entry, until uint64, r Role) error {
	if until == 0 {
		return nil
	}
	if r == RoleAdmin {
		return fail("TG-2", e.Seq, ErrMalformed)
	}
	return nil
}

// granted applies the access side of a grant at seq: it records the request it names (AR-7) and ends an active
// break-glass setup of the principal (BG-2).
func (v *VaultLog) granted(seq uint64, principal ID, request *Hash) {
	if request != nil {
		v.requests[*request] = seq
	}
	if bg := v.openSetup(principal); bg != nil {
		bg.End = seq
	}
}

// orgOwned checks BG-1: break-glass entries only in org-owned vaults.
func (v *VaultLog) orgOwned(e *Entry) error {
	if v.genesis.Owner.Org == nil {
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	return nil
}

// breakGlass validates and applies breakglass (BG-1): role read or write, wait and duration in range, the
// responder a member of the org at org_ref with the AccountRef of its membership (SR-5), not an active principal,
// without an active setup, and at most MaxBreakGlassSetups active setups.
func (v *VaultLog) breakGlass(e *Entry, o *OrgLog) error {
	var b BreakGlassBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	if err := checkSetup(e, &b); err != nil {
		return err
	}
	acct, err := v.resolveRef(e, "BG-1", b.Responder)
	if err != nil {
		return err
	}
	if err := orgMember(e, "BG-1", o, b.Responder, acct); err != nil {
		return err
	}
	id := b.Responder.Account
	if v.roleAt(id, e.Seq-1) != RoleNone {
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	if v.openSetup(id) != nil {
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	if v.openSetups() >= MaxBreakGlassSetups {
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	v.setups = append(v.setups, &BreakGlass{BreakGlassBody: b, Seq: e.Seq, Time: e.Time})
	return nil
}

// checkSetup checks the parameters of a breakglass body (BG-1).
func checkSetup(e *Entry, b *BreakGlassBody) error {
	switch b.Role {
	case RoleRead, RoleWrite:
	default:
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	if b.Wait > MaxBreakGlassWait {
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	if b.Duration < MinBreakGlassDuration {
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	if b.Duration > MaxBreakGlassDuration {
		return fail("BG-1", e.Seq, ErrMalformed)
	}
	return nil
}

// endBreakGlass validates and applies end-breakglass (BG-2): the responder has an active setup, which ends here.
func (v *VaultLog) endBreakGlass(e *Entry) error {
	var b EndBreakGlassBody
	if err := decodeBody(e, &b); err != nil {
		return err
	}
	bg := v.openSetup(b.Responder)
	if bg == nil {
		return fail("BG-2", e.Seq, ErrMalformed)
	}
	bg.End = e.Seq
	return nil
}

// openSetup returns the setup of a responder that no entry of the copy ended (active after the last entry), or nil.
func (v *VaultLog) openSetup(responder ID) *BreakGlass {
	for _, bg := range v.setups {
		if bg.Responder.Account != responder {
			continue
		}
		if bg.End == 0 {
			return bg
		}
	}
	return nil
}

// openSetups returns the number of setups that no entry of the copy ended.
func (v *VaultLog) openSetups() int {
	n := 0
	for _, bg := range v.setups {
		if bg.End == 0 {
			n++
		}
	}
	return n
}

// setupAt returns the setup of a responder active after entry s, or nil.
func (v *VaultLog) setupAt(responder ID, s uint64) *BreakGlass {
	for _, bg := range v.setups {
		if bg.Responder.Account != responder {
			continue
		}
		if bg.activeAt(s) {
			return bg
		}
	}
	return nil
}

// setupsAt returns the setups active after entry s, in log order.
func (v *VaultLog) setupsAt(s uint64) []*BreakGlass {
	var out []*BreakGlass
	for _, bg := range v.setups {
		if bg.activeAt(s) {
			out = append(out, bg)
		}
	}
	return out
}

// BreakGlass returns a copy of the setup of a responder active at Head (15 §3), and false if there is none.
func (v *VaultLog) BreakGlass(responder ID) (BreakGlass, bool) {
	bg := v.setupAt(responder, v.Head().Seq)
	if bg == nil {
		return BreakGlass{}, false
	}
	return *bg, true
}

// BreakGlasses returns copies of the setups active at Head, in log order.
func (v *VaultLog) BreakGlasses() []BreakGlass {
	var out []BreakGlass
	for _, bg := range v.setupsAt(v.Head().Seq) {
		out = append(out, *bg)
	}
	return out
}

// GrantedRequest returns the seq of the grant that names an access request (15 AR-4, AR-7), and false if no grant
// of the copy names it.
func (v *VaultLog) GrantedRequest(request Hash) (uint64, bool) {
	seq, ok := v.requests[request]
	return seq, ok
}
