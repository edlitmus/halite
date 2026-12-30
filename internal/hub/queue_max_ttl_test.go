package hub

import (
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
)

// A queued job may wait at most queue_max_ttl, a week by default, and one
// asking for longer is refused at submission rather than shortened. A job
// that is not queued is not held to it. --ttl was unbounded, so a queued
// job could reach a node weeks later (finding 112 of the 2026-12-10
// audit, DIVERGENCE 5.977).
func TestAQueuedJobMayWaitNoLongerThanQueueMaxTTL(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	submit := func(offline job.Offline, ttl time.Duration) error {
		_, err := l.server.Dispatch(Submission{Target: "*", Fun: "test.ping", Offline: offline, TTL: ttl})
		return err
	}

	if err := submit(job.Queue, DefaultQueueMaxTTL+time.Hour); err == nil || !strings.Contains(err.Error(), "queue_max_ttl") {
		t.Errorf("a queued job asking for more than a week: %v, want refused naming queue_max_ttl", err)
	}
	if err := submit(job.Queue, DefaultQueueMaxTTL); err != nil {
		t.Errorf("a queued job asking for exactly a week was refused: %v", err)
	}
	if err := submit(job.Skip, DefaultQueueMaxTTL+time.Hour); err != nil {
		t.Errorf("a job that is not queued was held to queue_max_ttl: %v", err)
	}

	l.server.QueueMaxTTL = 2 * time.Hour
	if err := submit(job.Queue, 3*time.Hour); err == nil || !strings.Contains(err.Error(), "2h0m0s") {
		t.Errorf("with queue_max_ttl 2h, a queued job asking for 3h: %v, want refused naming 2h", err)
	}
	if err := submit(job.Queue, 0); err != nil {
		t.Errorf("with queue_max_ttl 2h, a queued job on the default hour was refused: %v", err)
	}
}
