package pki_test

import (
	"testing"

	"github.com/halostat/halostat/internal/render"
)

// pki cannot import render, so it spells the template key's name itself and
// this holds the two together.
func TestTheTemplateRandomKeyIsNamedTheSameInPKIAndRender(t *testing.T) {
	if render.RandomKeyFile != "template-random.key" {
		t.Errorf("render.RandomKeyFile is %q; pki's layout migration names template-random.key", render.RandomKeyFile)
	}
}
