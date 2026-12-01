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
	"strings"
	"sync"
	"testing"
)

func resetResourcePatternCache() {
	resourcePatternCache.Range(func(k, _ any) bool {
		resourcePatternCache.Delete(k)
		return true
	})
	resourcePatternCacheSize.Store(0)
	resourcePatternCacheCost.Store(0)
	resourcePatternCacheFull.Store(false)
}

func TestMatchesResourceNameCachedPatterns(t *testing.T) {
	resetResourcePatternCache()
	t.Cleanup(resetResourcePatternCache)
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
		if _, ok := resourcePatternCache.Load(pattern); !ok {
			t.Errorf("pattern %q was not cached", pattern)
		}
	}
	first, _ := compileResourcePattern("^team-01-.*$")
	second, _ := compileResourcePattern("^team-01-.*$")
	if first == nil || first != second {
		t.Errorf("cached pattern was recompiled: %p != %p", first, second)
	}
}

func TestCompileResourcePatternSkipsLongPatterns(t *testing.T) {
	resetResourcePatternCache()
	t.Cleanup(resetResourcePatternCache)
	long := "^" + strings.Repeat("a", maxCachedResourcePatternLen) + "$"
	rule := &Rule{ResourcePatterns: []string{long}}
	if !rule.MatchesResourceName(strings.Repeat("a", maxCachedResourcePatternLen)) {
		t.Fatal("long pattern did not match")
	}
	if _, ok := resourcePatternCache.Load(long); ok {
		t.Fatal("long pattern was cached")
	}
}

func TestCompileResourcePatternCacheBoundedConcurrent(t *testing.T) {
	resetResourcePatternCache()
	t.Cleanup(resetResourcePatternCache)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < maxCachedResourcePatterns/4; i++ {
				_, _ = compileResourcePattern("^c-" + strconv.Itoa(g) + "-" + strconv.Itoa(i) + "$")
			}
		}(g)
	}
	wg.Wait()
	var entries int64
	resourcePatternCache.Range(func(_, _ any) bool { entries++; return true })
	if size := resourcePatternCacheSize.Load(); size != maxCachedResourcePatterns || entries != size {
		t.Fatalf("cache size %d, entries %d, want both %d", size, entries, maxCachedResourcePatterns)
	}
}

func TestCompileResourcePatternCacheBounded(t *testing.T) {
	resetResourcePatternCache()
	t.Cleanup(resetResourcePatternCache)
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

func TestCompileResourcePatternSkipsLargePrograms(t *testing.T) {
	resetResourcePatternCache()
	t.Cleanup(resetResourcePatternCache)
	large := `^\pL{1000}$`
	rule := &Rule{ResourcePatterns: []string{large}}
	if !rule.MatchesResourceName(strings.Repeat("a", 1000)) {
		t.Fatal("large pattern did not match")
	}
	cached, ok := resourcePatternCache.Load(large)
	if !ok || !cached.(compiledPattern).tooLarge || cached.(compiledPattern).re != nil {
		t.Fatalf("pattern with a large compiled program should be marked tooLarge without its program, got %+v", cached)
	}
	if !rule.MatchesResourceName(strings.Repeat("a", 1000)) {
		t.Fatal("large pattern did not match on the second call")
	}
}

func TestCompileResourcePatternCacheCostBounded(t *testing.T) {
	resetResourcePatternCache()
	t.Cleanup(resetResourcePatternCache)
	pattern := func(i int) string { return `^[a-z]{20}` + strconv.Itoa(i) + `[0-9]{20}$` }
	for i := 0; i < maxCachedResourcePatterns; i++ {
		_, _ = compileResourcePattern(pattern(i))
	}
	cost := resourcePatternCacheCost.Load()
	if cost > maxCachedResourcePatternsCost {
		t.Fatalf("cache cost %d exceeds bound %d", cost, maxCachedResourcePatternsCost)
	}
	size := resourcePatternCacheSize.Load()
	if size == 0 || size >= maxCachedResourcePatterns {
		t.Fatalf("expected the cost bound to stop caching after some entries and before the entry bound, size %d", size)
	}
	if !resourcePatternCacheFull.Load() {
		t.Fatal("cache not marked full")
	}
	if next := resourcePatternCost(pattern(maxCachedResourcePatterns)); cost+next <= maxCachedResourcePatternsCost {
		t.Fatalf("cache stopped with room left: cost %d + next %d <= %d", cost, next, maxCachedResourcePatternsCost)
	}
	var entries int64
	resourcePatternCache.Range(func(_, _ any) bool { entries++; return true })
	if entries != size {
		t.Fatalf("entries %d, size %d", entries, size)
	}
}

func TestCompileResourcePatternConcurrentSamePattern(t *testing.T) {
	resetResourcePatternCache()
	t.Cleanup(resetResourcePatternCache)
	const pattern = "^same-.*$"
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = compileResourcePattern(pattern)
		}()
	}
	wg.Wait()
	if size := resourcePatternCacheSize.Load(); size != 1 {
		t.Fatalf("cache size %d after concurrent misses for one pattern, want 1", size)
	}
	if cost := resourcePatternCacheCost.Load(); cost != resourcePatternCost(pattern) {
		t.Fatalf("cache cost %d, want %d", cost, resourcePatternCost(pattern))
	}
}
