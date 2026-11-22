// Command singlecond runs the singlecond analyzer, either standalone (singlecond ./core/...) or as a vet tool
// (go vet -vettool=$(command -v singlecond) ./core/...).
package main

import (
	"github.com/WayneNani/symbolon/tools/singlecond"
	"golang.org/x/tools/go/analysis/singlechecker"
)

func main() { singlechecker.Main(singlecond.Analyzer) }
