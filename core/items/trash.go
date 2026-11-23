package items

// Trash (spec 04 §5, TR-1…TR-3). The trash state is the authenticated plaintext key trashed; moving to the trash,
// restoring and purging are ordinary revisions written by the caller.

// TrashRetention is the time in seconds after which a writer's client purges an item in the trash (TR-3).
const TrashRetention = 30 * 24 * 3600

// InTrash reports whether p is in the trash (TR-1). A tombstone is not: it is purged.
func (p *Plain) InTrash() bool { return p.Trashed != 0 }

// TrashExpired reports whether p has been in the trash for at least TrashRetention seconds at now (TR-3). A trashed
// time in the future counts from now, so it never expires early.
func (p *Plain) TrashExpired(now uint64) bool {
	if !p.InTrash() {
		return false
	}
	if p.Trashed > now {
		return false
	}
	return now-p.Trashed >= TrashRetention
}
