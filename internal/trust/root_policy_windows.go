package trust

import "regexp"

// icacls (M) is the concrete FileSystemRights.Modify mask. Windows can
// include SYNCHRONIZE on an allow ACE. Exact equality is important: Modify
// does not include FILE_DELETE_CHILD, WRITE_DAC or WRITE_OWNER.
const (
	ntfsModify  = 0x000301bf
	synchronize = 0x00100000
)

// This only selects candidates for handle verification. A drive letter
// alone can be a substituted directory or a mapped share.
func rootModifyCandidate(path, sid string, mask uint32) bool {
	return len(path) == 3 && path[1:] == `:\` &&
		('A' <= path[0] && path[0] <= 'Z' || 'a' <= path[0] && path[0] <= 'z') &&
		sid == "S-1-5-11" && mask&^synchronize == ntfsModify
}

// Match the complete normalized VOLUME_NAME_GUID path, including the
// trailing slash. A directory below the root must never qualify.
var volumeRootName = regexp.MustCompile(`(?i)^\\\\\?\\Volume\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\\$`)
