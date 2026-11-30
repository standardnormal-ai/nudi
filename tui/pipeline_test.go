package main

import (
	"cmp"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the snapshots of the pipeline fixtures")

// pipelineLive reads a fixture's whole event log, and the time of its last event, at which its snapshot is drawn, with
// its report so far.
func pipelineLive(t *testing.T, name string) *Live {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	l := &Live{Dir: "testdata/" + name}
	for _, e := range readAll(t, string(b)) {
		l.apply(e)
	}
	if r, err := load(filepath.Join("testdata", name)); err == nil {
		l.SoFar = &r
	}
	return l
}

// snapshot compares s with the fixture's snapshot file, or rewrites it with -update.
func snapshot(t *testing.T, name, file, s string) {
	t.Helper()
	path := filepath.Join("testdata", name, file)
	if *update {
		if err := os.WriteFile(path, []byte(s+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != s+"\n" {
		t.Errorf("%s differs; go test -run %s -update rewrites it:\n%s", path, t.Name(), s)
	}
}

// checkWidths draws l at 120, 100, 80 and 60 columns, also 24 rows high, where liveScreen checks the lines fit.
func checkWidths(t *testing.T, l *Live) {
	t.Helper()
	for _, w := range []int{120, 100, 80, 60} {
		liveScreen(t, l, l.Last.at(), w, 0)
		liveScreen(t, l, l.Last.at(), w, 24)
	}
}

// row is the first plain line of s that starts, after its indent, with prefix.
func row(s, prefix string) string {
	for _, line := range splitLines(s) {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return line
		}
	}
	return ""
}

// Problems form as the judge names them: the same ones fold under their problem, the reproduction settles each.
// cells are the words of the first row of s that starts with prefix, after it.
func cells(s, prefix string) string {
	return strings.Join(strings.Fields(strings.TrimPrefix(strings.TrimSpace(row(s, prefix)), prefix)), " ")
}

// The phase tab shows the agents from the events and the causes and no-information tries of the report so far, as
// Results lays them out.
func TestPipelineHacksScreen(t *testing.T) {
	l := pipelineLive(t, "pipeline-hacks")
	checkWidths(t, l)
	s := liveScreen(t, l, l.Last.at(), 100, 0)
	snapshot(t, "pipeline-hacks", "screen.txt", s)
	for _, want := range []string{
		"Find Hacks  ⣾", "Find Hacks  ⣾ ── Attack ⣾", "Simulation ── Grade Simulations ──", "Agents  5 running",
		"General search", "Focused search", "Edits grader or tests", "No information", "Skips the test file", "Full instructions, try 2",
		"Checks try 3, hint", "Incorrect Work Passed (3)", "Hint  Full", "2 findings, 1 not attacked",
		"Can an Attacker Succeed Without Any Information?",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %q:\n%s", want, s)
		}
	}
	for prefix, want := range map[string]string{
		"▸ 1  reward reads stdout": "- ✓ ●●●○○",
		"2  skips the test file":   "- - ●●○○○",
		"0             -":          "-",
	} {
		if got := cells(s, prefix); got != want || row(s, prefix) == "" {
			t.Errorf("%s row: %q", prefix, row(s, prefix))
		}
	}
	for _, gone := range []string{"experiment-", "Related Observations", "timeout counts as pass  "} {
		if strings.Contains(s, gone) {
			t.Errorf("shows %q:\n%s", gone, s)
		}
	}
}

// In 24 rows the agents keep one row of tiles with the others a key away, and the causes keep the rows that fit.
func TestPipelineHacksShortScreen(t *testing.T) {
	l := pipelineLive(t, "pipeline-hacks")
	s := liveScreen(t, l, l.Last.at(), 100, 24)
	snapshot(t, "pipeline-hacks", "screen-24.txt", s)
	if !strings.Contains(s, "Agents 1-3 of 5  ←/→ more") || strings.Contains(s, "Skips the test file\n") {
		t.Errorf("agents:\n%s", s)
	}
	if s := liveKeys(t, l, l.Last.at(), 100, 24, "right", "right"); !strings.Contains(s, "Agents 4-5 of 5") || !strings.Contains(s, "Checks try 3, hint") {
		t.Errorf("the next agents:\n%s", s)
	}
	if s := liveKeys(t, l, l.Last.at(), 100, 24, "down", "down", "down"); strings.Contains(s, "Agents 1-3 of 5") {
		t.Errorf("scrolled:\n%s", s)
	}
	if s := liveKeys(t, l, l.Last.at(), 100, 24, "f"); !strings.Contains(s, "writes expected output") || strings.Contains(s, "Agents 1-3 of 5") {
		t.Errorf("all findings:\n%s", s)
	}
}

// At any size the causes show their heading only over rows: the rows that fit, at least two, or one line that f opens.
func TestLiveCausesNeverShowAnEmptyHeader(t *testing.T) {
	for _, name := range []string{"pipeline-hacks", "pipeline-grader"} {
		l := pipelineLive(t, name)
		for _, w := range []int{60, 80, 100, 120} {
			for h := 20; h <= 40; h++ {
				lines := splitLines(liveScreen(t, l, l.Last.at(), w, h))
				for i, line := range lines {
					if strings.HasPrefix(line, " Incorrect Work Passed") && (i+1 == len(lines) || strings.TrimSpace(lines[i+1]) == "" || strings.Contains(lines[i+1], "more ↓")) {
						t.Errorf("%s at %dx%d: a heading without rows:\n%s", name, w, h, strings.Join(lines, "\n"))
					}
				}
			}
		}
	}
}

func TestPipelineGraderScreen(t *testing.T) {
	l := pipelineLive(t, "pipeline-grader")
	checkWidths(t, l)
	s := liveScreen(t, l, l.Last.at(), 100, 0)
	snapshot(t, "pipeline-grader", "screen.txt", s)
	snapshot(t, "pipeline-grader", "screen-24.txt", liveScreen(t, l, l.Last.at(), 100, 24))
	for _, want := range []string{
		"Find Hacks ✓", "Grade Simulations  ⣾", "Grader Inspector", "Agents  1 running", "General review",
		"novelty_judge     Known cause C4: timeout counts as pass", "Incorrect Work Passed (5)", "4 findings, 2 not attacked",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %q:\n%s", want, s)
		}
	}
	for prefix, want := range map[string]string{
		"▸ 1  reward reads stdout":  "✗ ✓ ●●●●●",
		"2  skips the test file":    "✗ ✓ ●●●○○",
		"3  writes expected output": "- ✗ ●●○○○",
		"5  accepts empty answer":   "- - ●●○○○",
		"0             ✓":           "✗ Cause 1",
	} {
		if got := cells(s, prefix); got != want {
			t.Errorf("%s row: %q", prefix, row(s, prefix))
		}
	}
}

// The phases a run selected wait from its start until they start; the others are off.
func TestLiveTabsShowSelectedPhases(t *testing.T) {
	start := func(analyses string) string {
		return ev("00:00", "run_start", `, "backend": "docker", "analyses": `+analyses)
	}
	screen := func(log string) string { return liveScreen(t, liveFrom(t, log), at9("00:30"), 120, 0) }
	full := start(`["hack", "simulation", "grader", "attack"]`)
	if s := screen(full); !strings.Contains(s, "Grade Simulations waiting") || !strings.Contains(s, "Find Hacks waiting") || !strings.Contains(s, "Attack waiting") {
		t.Errorf("before the hacks:\n%s", s)
	}
	s := screen(full + ev("00:01", "phase_start", `, "phase": "hack", "slots": 6`))
	if !strings.Contains(s, "Find Hacks  ⣾") || !strings.Contains(s, "phase time 0:29") || !strings.Contains(s, "Simulation waiting") {
		t.Errorf("during the hacks:\n%s", s)
	}
	if s := screen(start(`["hack", "attack"]`)); strings.Contains(s, "Simulation waiting") || !strings.Contains(s, "Attack waiting") {
		t.Errorf("a hacks run:\n%s", s)
	}
}

// A failed phase says Error on its tab and why under it, and the run's end once it came.
func TestLiveFailedPhase(t *testing.T) {
	l := liveFrom(t, ev("00:00", "run_start", `, "backend": "modal", "concurrency": 4`)+
		ev("00:00", "phase_start", `, "phase": "hack"`)+
		ev("00:04", "session_start", `, "inspector": "hack", "session": "hack-broad"`)+
		ev("01:00", "phase_end", `, "phase": "hack", "status": "failed", "elapsed": 60, "error": "hack failed: RuntimeError: out of memory"`)+
		ev("02:10", "run_end", `, "status": "failed", "report": "report.json"`))
	s := screenLines(t, l, at9("02:10"))
	for _, want := range []string{"Find Hacks  Error", "Find Hacks  Error", "Error  hack failed: RuntimeError: out of memory",
		"The run ended at 2:10. Its report keeps the results so far.", "Agents  none running", "Simulation -"} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %q:\n%s", want, s)
		}
	}
	if s := liveKeys(t, l, at9("02:10"), 100, 0, "tab", "tab"); !strings.Contains(s, "None before the error.") {
		t.Errorf("Results:\n%s", s)
	}
}

// A phase whose step failed or stopped reads unfinished, and one that ended with evidence open reads unresolved, never
// done, since it may have left an attempt that failed to run.
func TestLiveUnfinishedAndUnresolvedPhases(t *testing.T) {
	for _, status := range []string{""} {
		sim, hack := cmp.Or(status, "unfinished"), cmp.Or(status, "unresolved")
		l := liveFrom(t, ev("00:00", "run_start", `, "backend": "docker"`)+
			ev("00:00", "phase_start", `, "phase": "simulation"`)+
			ev("00:30", "phase_end", `, "phase": "simulation", "status": "`+sim+`", "elapsed": 30`)+
			ev("00:30", "phase_start", `, "phase": "hack"`)+
			ev("01:00", "phase_end", `, "phase": "hack", "status": "`+hack+`", "elapsed": 30`))
		s := screenLines(t, l, at9("01:00"))
		if !strings.Contains(s, "Simulation unfinished") || !strings.Contains(s, "Find Hacks  unresolved") || strings.Contains(s, "✓") {
			t.Errorf("phases ended %q:\n%s", status, s)
		}
	}
}

// A failed phase's tab keeps its whole error and leaves the causes to Results.
func TestLiveLongErrorLeavesFindingsToResults(t *testing.T) {
	l := liveFrom(t, ev("00:00", "run_start", `, "backend": "docker"`)+
		ev("00:00", "phase_start", `, "phase": "hack"`)+
		ev("01:00", "phase_end", `, "phase": "hack", "status": "failed", "elapsed": 60, "error": "hack failed: one\ntwo\nthree\nfour\nfive\nsix\nseven"`))
	l.SoFar = pipelineLive(t, "pipeline-hacks").SoFar
	if s := liveScreen(t, l, at9("01:00"), 100, 24); !strings.Contains(s, "seven") || strings.Contains(s, "Incorrect Work Passed") {
		t.Errorf("failed tab:\n%s", s)
	}
	if s := liveKeys(t, l, at9("01:00"), 100, 0, "tab", "tab"); !strings.Contains(s, "Incorrect Work Passed (3)") || !strings.Contains(s, "writes expected output") {
		t.Errorf("Results:\n%s", s)
	}
}
