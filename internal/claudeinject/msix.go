package claudeinject

// Pinned Windows package identity (including revision), byte count and SHA-256.
const (
	OfficialMSIXVersion = officialVersion + ".0"
	OfficialMSIXBytes   = 318793000
	OfficialMSIXDigest  = "e15bd89b5847bfb37f310eea81508a768a30c9156756bf9a1e3d44b93942b6d9"
)

// DesktopImportReceipt deliberately excludes the source path and Windows
// account. A successful import never installs or registers a system package.
type DesktopImportReceipt struct {
	Version        string `json:"version"`
	Package        string `json:"package"`
	Files          int    `json:"verified_files"`
	AlreadyPresent bool   `json:"already_present"`
}
