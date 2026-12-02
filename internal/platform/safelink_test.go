package platform

import "testing"

// A link from the platform is written into SARIF and the step summary: only
// an absolute https URL with a host and no credentials is kept.
func TestSafeLink(t *testing.T) {
	for in, want := range map[string]string{
		"https://console.example/findings/1": "https://console.example/findings/1",
		" https://console.example/x ":        "https://console.example/x",
		"http://console.example/findings/1":  "",
		"javascript:alert(1)":                "",
		"https://user:pw@console.example/x":  "",
		"/findings/1":                        "",
		"https://console.example/a b":        "",
		"https://console.example/a)<script>": "",
		"":                                   "",
	} {
		if got := safeLink(in); got != want {
			t.Errorf("safeLink(%q) = %q, want %q", in, got, want)
		}
	}
}
