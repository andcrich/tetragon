// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package javaattach

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHotSpotLoadResponse(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		message string
		want    string
	}{
		{name: "loaded", message: "return code: 0\n"},
		{name: "noexec", message: "/tmp/agent.so was not loaded.\n/tmp/agent.so: failed to map segment from shared object\n", want: "was not loaded"},
		{name: "agent failure", message: "return code: -1\n", want: "reported failure"},
		{name: "HotSpot error", status: 1, message: "attach failed\n", want: "status 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkLoadResponse(tc.status, tc.message)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("response error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestMappedNamespaceID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "uid_map")
	if err := os.WriteFile(path, []byte("0 943783936 65536\n65536 1000000000 4096\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host uint64
		want uint64
		ok   bool
	}{
		{host: 943783936, want: 0, ok: true},
		{host: 943784936, want: 1000, ok: true},
		{host: 1000000005, want: 65541, ok: true},
		{host: 0},
	} {
		got, err := mappedNamespaceID(path, tc.host)
		if (err == nil) != tc.ok || (tc.ok && got != tc.want) {
			t.Errorf("host ID %d: got %d, error %v; want %d, mapped %v", tc.host, got, err, tc.want, tc.ok)
		}
	}
}
