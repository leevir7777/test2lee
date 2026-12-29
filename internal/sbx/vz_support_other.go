//go:build !darwin || !cgo

package sbx

func vzSupported() bool               { return false }
func nativeLimaLimits() limaResources { return limaResources{} }
