package store

import "testing"

func TestAlignCNAMapsFreeTextNamesToNVDNames(t *testing.T) {
	nvd := [][2]string{{"apache", "http_server"}, {"fedoraproject", "fedora"}}
	if got := alignCNA("apache_software_foundation", "apache_http_server", nvd); len(got) != 1 || got[0] != [2]string{"apache", "http_server"} {
		t.Errorf("apache: %v", got)
	}
	// a CNA name that matches nothing NVD lists keeps its own names (it will simply never be found)
	if got := alignCNA("acme", "widget", nvd); len(got) != 1 || got[0] != [2]string{"acme", "widget"} {
		t.Errorf("no match: %v", got)
	}
	// the vendor must fit too: same product name under another vendor is not attributed
	if got := alignCNA("otherco", "http_server", nvd); len(got) != 1 || got[0] != [2]string{"otherco", "http_server"} {
		t.Errorf("vendor mismatch: %v", got)
	}
	// ambiguous: one CNA product name fits several NVD products -> no hint rather than a multiplied one
	fw := [][2]string{{"qualcomm", "snapdragon_460_firmware"}, {"qualcomm", "snapdragon_480_firmware"}}
	if got := alignCNA("qualcomm", "snapdragon", fw); got != nil {
		t.Errorf("ambiguous mapping must be dropped: %v", got)
	}
	if got := alignCNA("apache", "http_server", nil); len(got) != 1 {
		t.Errorf("no NVD pairs: %v", got)
	}
}
