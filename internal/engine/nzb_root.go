package engine

import (
	"encoding/xml"
	"fmt"
	"strings"
	"unicode"
)

// errNotAnNZB is a download that answered with another document. Its text
// says what came instead: a link that returns a login page needs a different
// fix from an indexer that refused the grab.
type errNotAnNZB struct{ reason string }

func (e *errNotAnNZB) Error() string { return "invalid NZB root: " + e.reason }

// notAnNZB names the document whose root is [start].
func notAnNZB(start xml.StartElement) error {
	switch strings.ToLower(start.Name.Local) {
	case "html", "head", "body":
		return &errNotAnNZB{"the NZB link returned a web page, such as a login page from a proxy in front of the server"}
	case "error":
		// Newznab: <error code="..." description="..."/>.
		var code, description string
		for _, a := range start.Attr {
			switch strings.ToLower(a.Name.Local) {
			case "code":
				code = a.Value
			case "description":
				description = a.Value
			}
		}
		reason := "the indexer refused the download"
		if d := displayable(description, 120); d != "" {
			reason += ": " + d
		}
		if c := displayable(code, 8); c != "" {
			reason += fmt.Sprintf(" (code %s)", c)
		}
		return &errNotAnNZB{reason}
	default:
		if name := displayable(start.Name.Local, 32); name != "" {
			return &errNotAnNZB{"the NZB link returned a \"" + name + "\" document instead of an NZB"}
		}
		return &errNotAnNZB{"the NZB link returned another document instead of an NZB"}
	}
}

// displayable keeps text a remote server chose short and printable, without
// what the engine treats as a sign of a URL or message ID in a reason.
func displayable(s string, limit int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r == '<' || r == '>' || r == '@':
			continue
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			b.WriteRune(' ')
		}
	}
	out := strings.ReplaceAll(b.String(), "://", " ")
	if len([]rune(out)) > limit {
		out = string([]rune(out)[:limit]) + "…"
	}
	return strings.TrimSpace(out)
}
