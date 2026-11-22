package singlecond_test

import (
	"testing"

	"github.com/WayneNani/symbolon/tools/singlecond"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestAnalyzer(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), singlecond.Analyzer, "a")
}
