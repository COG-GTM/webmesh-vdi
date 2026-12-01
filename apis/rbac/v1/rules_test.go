/*

Copyright 2020,2021 Avi Zimmerman

This file is part of kvdi.

kvdi is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

kvdi is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with kvdi.  If not, see <https://www.gnu.org/licenses/>.

*/

package v1

import (
	"regexp"
	"strconv"
	"testing"
)

func TestMatchesResourceNameCachedPatterns(t *testing.T) {
	patterns := []string{"^team-01-.*$", "admin", "[invalid", ".*", "^exact$"}
	names := []string{"team-01-desktop", "team-02-desktop", "admin", "superadmin", "exact", "inexact", ""}
	for _, pattern := range patterns {
		rule := &Rule{ResourcePatterns: []string{pattern}}
		for _, name := range names {
			want := false
			if re, err := regexp.Compile(pattern); err == nil {
				want = re.MatchString(name)
			}
			for i := 0; i < 2; i++ {
				if got := rule.MatchesResourceName(name); got != want {
					t.Errorf("pattern %q name %q call %d: got %v, want %v", pattern, name, i, got, want)
				}
			}
		}
	}
}

func TestCompileResourcePatternCacheBounded(t *testing.T) {
	for i := 0; i < maxCachedResourcePatterns+100; i++ {
		rule := &Rule{ResourcePatterns: []string{"^bounded-" + string(rune('a'+i%26)) + "-" + strconv.Itoa(i) + "$"}}
		if !rule.MatchesResourceName("bounded-" + string(rune('a'+i%26)) + "-" + strconv.Itoa(i)) {
			t.Fatalf("pattern %d did not match", i)
		}
	}
	if size := resourcePatternCacheSize.Load(); size > maxCachedResourcePatterns {
		t.Fatalf("cache size %d exceeds bound %d", size, maxCachedResourcePatterns)
	}
}
