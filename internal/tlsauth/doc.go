// Package tlsauth answers whether this process refuses P-256
// certificates, under Go's GODEBUG tlsauth setting, and turns a P-256
// certificate into an error that names it and the remedy.
//
// halostat-hub and halostat-api default to tlsauth=no256ecc (DIVERGENCE
// 5.804.10). The answer is measured with one in-memory handshake rather
// than read from the setting. It is its own package so that certreload,
// which transport imports, can refuse a P-256 pair it reloads
// (5.804.14).
package tlsauth
