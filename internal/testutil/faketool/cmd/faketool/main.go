// Command faketool is the stand-in binary that faketool.Install puts on PATH under a tool's name ("nmap", "nuclei").
// It reads <tool>.faketool.json next to itself and plays that tool.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"babylon/internal/testutil/faketool/play"
)

func main() {
	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	tool := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	b, err := os.ReadFile(filepath.Join(filepath.Dir(self), tool+play.SpecSuffix))
	if err != nil {
		fmt.Fprintln(os.Stderr, "faketool: no spec for", tool, err)
		os.Exit(2)
	}
	var s play.Spec
	if err := json.Unmarshal(b, &s); err != nil {
		fmt.Fprintln(os.Stderr, "faketool:", err)
		os.Exit(2)
	}
	os.Exit(play.Run(tool, s, os.Args[1:]))
}
