module github.com/edlitmus/halite

go 1.27.0

toolchain go1.27.5

// Refuse a TLS key exchange that is X25519 or P-256 alone, in every binary
// and test this module builds: the default build's outbound connections
// otherwise took one from a server that offered nothing better (issue 1207,
// DIVERGENCE 5.981). An operator who must reach such a server can start the
// process with GODEBUG=tlskex=all.
godebug tlskex=no256ecc

require golang.org/x/sys v0.47.0
