package items

// Trash (spec 04 §5, TR-1…TR-3). The trash state is the authenticated plaintext key trashed; moving to the trash,
// restoring and purging are ordinary revisions written by the caller.

// TrashRetention is the time in seconds after which a writer's client purges an item in the trash (TR-3).
const TrashRetention = 30 * 24 * 3600

// InTrash reports whether p is in the trash (TR-1). A tombstone is not: it is purged.
func (p *Plain) InTrash() bool { return p.Trashed != 0 }

// trashedFloor is 2026-01-01: nothing was trashed before there was a trash, so an earlier time is that of a wrong clock (TR-3).
const trashedFloor = 1_767_225_600

// TrashExpired reports whether a client purges p by itself at now (TR-3): it has been in the trash for at least TrashRetention
// seconds, and the client knows its type (IT-9). A trashed time in the future counts from now, so it never expires early. An agent
// record never expires: while the server accepts its machine, the list of agents shows that only by the record (23 AG-5).
func (p *Plain) TrashExpired(now uint64) bool {
	if p.Trashed < trashedFloor || p.Trashed > now {
		return false
	}
	return now-p.Trashed >= TrashRetention && p.Type != TypeAgent && p.Supported()
}
