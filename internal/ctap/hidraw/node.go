package hidraw

// Node is a FIDO hidraw node that the device broker found (27 HB-2).
type Node struct {
	// Name is the node below /dev (hidrawN).
	Name string
	// Path is the resolved sysfs node (/sys/devices/…/hidraw/hidrawN). It names the physical device: a node that
	// was renumbered or replaced since it was found has another path.
	Path string
}
