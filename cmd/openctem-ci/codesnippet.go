package main

import (
	"os"
	"strings"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/codesnippet"
)

// envCodeSnippets turns off the code of the results (the flagged lines and
// the lines around them): "false" sends only the hash of the flagged lines.
const envCodeSnippets = "OPENCTEM_CODE_SNIPPETS"

// codeSnippets reports whether the results of a capability get their code
// from the checked-out tree: sast and iac, unless turned off. A secret scan
// never does (codesnippet never reads a secret finding either).
func codeSnippets(capability string, getenv func(string) string) bool {
	if capability != "sast" && capability != "iac" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(getenv(envCodeSnippets))) {
	case "false", "0", "off", "no":
		return false
	}
	return true
}

// fillCode reads the code of r's locations from the tree at root through an
// os.Root: no path, ".." or symbolic link leaves the tree. Credentials in
// the code and the raw secrets known to this run are masked.
func fillCode(r *ctis.Report, root string, known []string) (codesnippet.Stats, error) {
	rt, err := os.OpenRoot(root)
	if err != nil {
		return codesnippet.Stats{}, err
	}
	defer func() { _ = rt.Close() }()
	return codesnippet.Fill(r, rt.FS(), codesnippet.Options{Known: known}), nil
}

// logCode says what fillCode did.
func (s *scanJob) logCode(st codesnippet.Stats) {
	if st.Locations == 0 {
		return
	}
	s.logf("[%s] code shown for %d location(s), %d could not be read", s.c.Name, st.Locations-st.Unreadable-st.Mismatched, st.Unreadable)
	if st.Mismatched > 0 {
		s.warnf("[%s] %d location(s) name code the checked-out file does not hold at those lines: the tool's code is kept, without the lines around it", s.c.Name, st.Mismatched)
	}
}
