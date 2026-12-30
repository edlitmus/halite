package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/returner"
)

// openReturner builds the configured returner of SPEC 20.3.
//
// At startup rather than at first use, and fatally: a returner that is
// misconfigured is discovered here, by the operator who wrote it, and
// not three weeks later by the absence of the returns they were relying
// on. The whole reason `returner:` exists is that somebody wants the
// returns somewhere.
func (n *node) openReturner(post func(context.Context, *job.Return) error) {
	name := n.cfg.String("returner", "local")
	stateDir := nodeStateDir(n.cfg)

	opts := returner.Options{
		StateDir: stateDir,
		NodeID:   n.nodeID,
		Post:     post,
		Bridged:  n.bridgedReturner,
		Timeout:  n.cfg.Duration("returner_timeout", 30*time.Second),
		Log: func(level, msg string, kv ...any) {
			if n.log == nil {
				return
			}
			switch level {
			case "warn":
				n.log.Warn(msg, kv...)
			default:
				n.log.Info(msg, kv...)
			}
		},

		Path:      n.cfg.String("returner_file", ""),
		MaxBytes:  n.cfg.Int("returner_file_max_size", 0),
		KeepFiles: int(n.cfg.Int("returner_file_keep", 5)),

		SyslogAddress:  n.cfg.String("returner_syslog_address", ""),
		SyslogNetwork:  n.cfg.String("returner_syslog_network", "tcp"),
		SyslogTag:      n.cfg.String("returner_syslog_tag", "halostat"),
		SyslogFacility: n.cfg.String("returner_syslog_facility", "daemon"),
		SyslogTLS:      n.cfg.Bool("returner_syslog_tls", false),
		SyslogCAFile:   n.cfg.String("returner_syslog_ca_file", ""),

		URL:         n.cfg.String("returner_webhook_url", ""),
		CAFile:      n.cfg.String("returner_webhook_ca_file", ""),
		Secret:      returnerSecret(n),
		Hash:        n.cfg.String("returner_webhook_hash", "sha256"),
		MaxAttempts: int(n.cfg.Int("returner_webhook_attempts", 5)),
		SpoolDir:    filepath.Join(stateDir, "returner-spool"),
		SpoolMax:    n.cfg.Int("returner_spool_max_size", 256<<20),

		SMTPAddress:  n.cfg.String("returner_smtp_address", ""),
		SMTPFrom:     n.cfg.String("returner_smtp_from", ""),
		SMTPTo:       splitList(n.cfg.String("returner_smtp_to", "")),
		SMTPSubject:  n.cfg.String("returner_smtp_subject", ""),
		SMTPUsername: n.cfg.String("returner_smtp_username", ""),
		SMTPPassword: n.cfg.String("returner_smtp_password", ""),
		SMTPTLS:      n.cfg.Bool("returner_smtp_tls", true),
	}

	built, err := returner.New(name, opts)
	switch {
	case err == nil:
		n.returns = built
	case errors.Is(err, returner.ErrNotBuiltIn), errors.Is(err, errExtensionNotReady):
		// Not fatal, and this is the deadlock it avoids: a returner
		// that is an extension arrives through
		// `saltutil.sync_returners`, which needs a running node. A node
		// that refused to start could never be sent the thing it is
		// waiting for.
		//
		// Every return fails with the reason rather than going
		// somewhere else. Falling back to `local` would put the
		// estate's returns in a file nobody is watching while the
		// configuration says they are in a database.
		if n.log != nil {
			n.log.Warn("the configured returner is not available; returns will fail until it is",
				"returner", name, "error", err.Error())
		}
		n.returns = returner.Unavailable(name, err)
	default:
		// A misconfiguration the operator can fix by reading: a bad
		// address, a missing secret, an http:// webhook url.
		cli.Fatalf("returner: %v", err)
	}
}

// returnerSecret reads the webhook signing secret from a file when one
// is named, and from the configuration otherwise.
//
// The file is the one to use. A secret in the node configuration is a
// secret in whatever the configuration is distributed by, which for
// most estates is the state tree it is also managing.
func returnerSecret(n *node) string {
	if path := n.cfg.String("returner_webhook_secret_file", ""); path != "" {
		raw, err := config.ReadSecretFile(path)
		if err != nil {
			cli.Fatalf("returner: %v", err)
		}
		return raw
	}
	return n.cfg.String("returner_webhook_secret", "")
}

func splitList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
