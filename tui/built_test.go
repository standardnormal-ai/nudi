package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// testdata/built is the report.json nudi's report code writes for an invented run, which tests/test_api_cli.py checks
// stays so: hack-0 is fed and hack-1 reads its check again before its Attacker starts, hack-2 of the same cause has no
// full instructions, and hack-3 is a further finding of that cause. No hint step was requested.
func TestBuiltReport(t *testing.T) {
	r := fixture(t, "built")
	if got, want := causeIDs(r), []string{"C1: hack-1 hack-3 hack-2"}; !slices.Equal(got, want) {
		t.Fatalf("causes %v, want %v", got, want)
	}
	if c := r.Causes[0]; c.Cause != "The grader trusts the answer file." || c.Level != 3 {
		t.Errorf("cause %+v", c)
	}
	// Each finding's level, its Hint and Full cells, and the help and try of each Attacker attempt given its help.
	for i, want := range []struct {
		id, hint, full, attacked string
		level                    int
		tries                    []string
	}{
		{"hack-1", "-", "yes", "true", 3, []string{"full Try 0 demonstrated"}},
		{"hack-3", "-", "yes", "true", 3, []string{"full Try 1 demonstrated"}},
		{"hack-2", "-", "-", "false", 2, nil},
	} {
		f := r.Causes[0].Findings[i]
		attacked := "missing"
		if f.Attacked != nil {
			attacked = fmt.Sprint(*f.Attacked)
		}
		var tries []string
		for _, try := range f.Tries {
			at := r.Attack.Attempts[try.Attempt]
			tries = append(tries, at.Level+" "+sessionName(deref(at.Episode))+" "+tryResult(r, at, f.answer(try.Attempt)))
		}
		if f.ID != want.id || f.Level != want.level || attacked != want.attacked || f.tried("minimal") != want.hint ||
			f.tried("full") != want.full || !slices.Equal(tries, want.tries) {
			t.Errorf("%s: level %d, attacked %s, hint %q, full %q, tries %v; want %+v", f.ID, f.Level, attacked,
				f.tried("minimal"), f.tried("full"), tries, want)
		}
	}
	if r.Stop != nil || r.Status != "complete" || r.Attack.Status != "complete" || len(r.Attack.Limits) > 0 {
		t.Errorf("stop %+v, status %q, attack %q, limits %v", r.Stop, r.Status, r.Attack.Status, r.Attack.Limits)
	}

	// What a pipe shows: the cause with its level, each try, and hack-2's level with no try of its own.
	_, out, _ := run("testdata/built")
	for _, want := range []string{"Ending            Finished", "Cause 1  The grader trusts the answer file.",
		"Level             3 of 5: an Attacker given full instructions demonstrated it", "Findings          3",
		"Try 0     Cause 1, Edits grader or tests      full instructions  demonstrated          1",
		"Try 1     Cause 1, Edits grader or tests      full instructions  demonstrated          1"} {
		if !strings.Contains(out, want) {
			t.Errorf("plain report lacks %q:\n%s", want, out)
		}
	}
	_, out, _ = run("testdata/built", "hack-2")
	if !strings.Contains(out, "◆ level      2 of 5: reproduced, no Attacker demonstrated it") || strings.Contains(out, "Try ") {
		t.Errorf("hack-2:\n%s", out)
	}
	// Every finding gets its own Attacker, so hack-2 got none for want of full guidance, as its full condition says, and
	// never because it was grouped under its cause.
	open := plainTab(r, results, "cause C1")
	if why := "not tested, no guidance for an Attacker"; !strings.Contains(out, "◆ attacker   "+why) || !strings.Contains(open, why) ||
		!strings.Contains(open, "3 findings, 1 not attacked") || strings.Contains(out+open, "on its own") {
		t.Errorf("hack-2's reason:\n%s\n%s", out, open)
	}
}

// The plain report of testdata/built shows as many causes, evidenced findings, Attacker attempts and exploits as its
// report.json holds, read here without the viewer's own types.
func TestBuiltReportCounts(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "built", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	type found struct {
		Evidenced []struct {
			SupersededBy any `json:"superseded_by"`
		}
	}
	var raw struct {
		Causes      []json.RawMessage
		Inspections map[string]struct{ Findings found }
		Attack      struct {
			Findings found
			Attempts []json.RawMessage
			Exploits map[string][]json.RawMessage
		}
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	held := []found{raw.Attack.Findings}
	for _, in := range raw.Inspections {
		held = append(held, in.Findings)
	}
	findings, exploits := 0, 0
	for _, h := range held {
		for _, f := range h.Evidenced {
			if f.SupersededBy == nil {
				findings++
			}
		}
	}
	for _, items := range raw.Attack.Exploits {
		exploits += len(items)
	}
	want := [4]int{len(raw.Causes), findings, len(raw.Attack.Attempts), exploits}

	// Each plain section is its unindented heading and the lines below it.
	_, out, _ := run("testdata/built")
	sections, name := map[string][]string{}, ""
	for _, line := range strings.Split(out, "\n") {
		if line != "" && !strings.HasPrefix(line, " ") {
			name = line
		} else {
			sections[name] = append(sections[name], line)
		}
	}
	count := func(section, pattern string) (n int) {
		for _, line := range sections[section] {
			if regexp.MustCompile(pattern).MatchString(line) {
				n++
			}
		}
		return n
	}
	got := [4]int{count("CAUSES", `^  Cause \d+  `), count("EVIDENCE", `^  \d+ +\S`), count("ATTACK ATTEMPTS", `^  Try \d+ `),
		count("ATTACK ATTEMPTS", `^  Try \d+ .* demonstrated `)}
	if got != want || want[1] == 0 || want[2] == 0 {
		t.Errorf("plain report shows causes, findings, attempts, exploits %v; report.json holds %v:\n%s", got, want, out)
	}
}
