package app

import "testing"

func TestUserAgent(t *testing.T) {
	tests := []struct {
		version string
		want    string
	}{
		{version: "", want: Name},
		{version: "1.2.3", want: Name + "/1.2.3"},
		{version: "0.1.0", want: Name + "/0.1.0"},
	}

	for _, tt := range tests {
		if got := UserAgent(tt.version); got != tt.want {
			t.Fatalf("UserAgent(%q) = %q, want %q", tt.version, got, tt.want)
		}
	}
}
