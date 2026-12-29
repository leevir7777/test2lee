package sbx

// BuildVersion is stamped by scripts/build-sbx.sh via -ldflags -X. It is
// shown in the workbench header so the page never lags behind VERSION.
var BuildVersion = "0.5.1"

// BuildCommit is stamped by scripts/build-sbx.sh via -ldflags -X. Ready
// responses must report this embedded value rather than trusting a sibling
// build-info.json that may have been replaced after the binary was built.
var BuildCommit = "unknown"
