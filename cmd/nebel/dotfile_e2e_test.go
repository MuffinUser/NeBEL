// Copyright (C) 2026 Marwin Moellers
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression test for a reported 2026-12-05 failure: `git checkout`/`git add`
// aborted with filterop.ErrNoMatchingRule for ".acme.env", and the report
// suspected the leading dot ("i had this issue with a file prefixed with '.'").
//
// The dot is not the cause. doublestar's glob matcher has no special case for
// a dot-prefixed basename: ".acme.env" matches "*.env" and "**/*.env" exactly
// as "acme.env" does, and git's own `check-attr` agrees for every root-level
// path — the two matchers do not diverge on dotfiles at all. The only
// divergence between .gitattributes and doublestar semantics is depth-related
// (a bare pattern matches recursively in .gitattributes but only at the depth
// it's written at in doublestar, per config.Rule.Files), and that applies
// identically to dot-prefixed and non-dot-prefixed files.
//
// So this test pins BOTH halves of that conclusion end to end, through the
// real git filter driver rather than just config.MatchRule:
//
//   - a dotfile at the depth its bare pattern names must encrypt normally
//     (this is the case the report most likely hit, if ".acme.env" sat at the
//     repository root and the reported failure came from somewhere else); and
//   - a dotfile in a subdirectory under a bare "*.env" rule must fail loudly
//     with ErrNoMatchingRule, never commit as plaintext — the same P07
//     behavior a non-dotted "config/prod.env" gets, proving the dot is
//     irrelevant to it.
func TestDotfileFilterSemantics(t *testing.T) {
	pathEnv := pathEnvWithBin(t)
	repo := newTestRepo(t, pathEnv)

	initWithPassword(t, repo, pathEnv, "test-password-123")
	runIn(t, repo, pathEnv, "nebel", "add", "file", "*.env")

	// (1) Root-level dotfile: matches "*.env" at the depth it's written at,
	// exactly like a non-dotted name. Must round-trip through the filter.
	rootPlaintext := "DB_PASSWORD=root-dotfile-secret\n"
	if err := os.WriteFile(filepath.Join(repo, ".acme.env"), []byte(rootPlaintext), 0o644); err != nil {
		t.Fatal(err)
	}
	runIn(t, repo, pathEnv, "git", "add", "--", ".acme.env")
	runIn(t, repo, pathEnv, "git", "commit", "-q", "-m", "add root-level dotfile")

	stored := runIn(t, repo, pathEnv, "git", "show", "HEAD:.acme.env")
	if !strings.HasPrefix(stored, "ENC[") {
		t.Errorf("root-level dotfile's committed blob is not ciphertext: %q\n(the leading dot should not affect matching)", stored)
	}

	// Smudge back out of the working tree must restore the original bytes.
	runIn(t, repo, pathEnv, "git", "checkout", "HEAD", "--", ".acme.env")
	onDisk, err := os.ReadFile(filepath.Join(repo, ".acme.env"))
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != rootPlaintext {
		t.Errorf("root-level dotfile did not smudge back to its plaintext:\ngot  %q\nwant %q", onDisk, rootPlaintext)
	}

	// (2) Same glob, dotfile now in a subdirectory: git routes it through the
	// filter (a bare .gitattributes pattern matches at any depth) but
	// doublestar does not, so the filter must fail the operation outright
	// rather than commit the secret as plaintext. A non-dotted file in the
	// same position behaves identically — see
	// TestAddFileBareGlobDoesNotSilentlyCommitPlaintextInSubdirectory — which
	// is the point: the dot is not what breaks it.
	configDir := filepath.Join(repo, "config")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	subPlaintext := "DB_PASSWORD=sub-dotfile-secret\n"
	if err := os.WriteFile(filepath.Join(configDir, ".acme.env"), []byte(subPlaintext), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := runInExpectingError(t, repo, pathEnv, "git", "add", "--", "config/.acme.env")
	if err == nil {
		t.Fatalf("git add config/.acme.env: want an error (bare-glob/depth mismatch), got success:\n%s", out)
	}
	if !strings.Contains(out, "no rule") && !strings.Contains(out, "ErrNoMatchingRule") && !strings.Contains(out, "filterop:") {
		t.Errorf("git add error output = %q, want it to mention the rule mismatch", out)
	}
	if !strings.Contains(out, ".gitattributes") {
		t.Errorf("git add error output = %q, want it to point at the .gitattributes/.nebel.yaml mismatch", out)
	}

	// Nothing staged, plaintext or otherwise.
	status := runIn(t, repo, pathEnv, "git", "status", "--porcelain")
	if strings.Contains(status, "config/.acme.env") {
		t.Errorf("git status shows config/.acme.env staged despite the filter error:\n%s", status)
	}
}