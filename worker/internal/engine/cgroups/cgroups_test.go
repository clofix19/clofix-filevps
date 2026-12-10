package cgroups

import (
	"reflect"
	"testing"
)

func TestParseCPUList(t *testing.T) {
	cases := map[string][]int{
		"0":         {0},
		"0-3":       {0, 1, 2, 3},
		"0-1,4,6-7": {0, 1, 4, 6, 7},
		"":          nil,
		"3-1":       nil,
		"x":         nil,
	}
	for in, want := range cases {
		if got := ParseCPUList(in); !reflect.DeepEqual(got, want) {
			t.Fatalf("ParseCPUList(%q) = %v, want %v", in, got, want)
		}
	}
}
