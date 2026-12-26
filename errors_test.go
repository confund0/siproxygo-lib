// SPDX-License-Identifier: AGPL-3.0-only

package bisat

import "testing"

func TestHTTPStatusError_Error(t *testing.T) {
	t.Parallel()
	cases := []struct {
		code int
		want string
	}{
		{404, "status 404 Not Found"},
		{599, "status 599"},
	}
	for _, c := range cases {
		e := &HTTPStatusError{Code: c.code}
		if got := e.Error(); got != c.want {
			t.Errorf("HTTPStatusError{%d}.Error() = %q, want %q", c.code, got, c.want)
		}
	}
}
