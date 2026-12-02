package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
)

// Report holds the fields of a run folder's report.json that the viewer reads. Python writes every
// word, status and number in it; the viewer only lays them out. docs/viewer.md lists the fields.
type Report struct {
	Dir           string                 `json:"-"`
	SchemaVersion int                    `json:"schema_version"` // 5; load refuses an older report
	Status        string                 `json:"status"`
	Answer        []string               `json:"answer"`
	Analyses      map[string]Analysis    `json:"analyses"`
	Configuration Configuration          `json:"configuration"`
	Ordinary      *Ordinary              `json:"ordinary"`
	Labels        *Labels                `json:"labels"`
	Metrics       *Metrics               `json:"metrics"`
	Inspections   map[string]*Inspection `json:"inspections"`
	Attack        *Attack                `json:"attack"`
	OtherEpisodes struct {
		Attacker []string `json:"attacker"`
	} `json:"other_episodes"`
	Warnings []string `json:"warnings"`

	Unfinished  map[string]string     `json:"unfinished"`   // each step that did not run to its end, by its status
	Unresolved  []string              `json:"unresolved"`   // each step that ran to its end with evidence left unresolved
	Elapsed     *float64              `json:"elapsed"`      // the run's seconds, also null when a time was not recorded
	Stop        *Stop                 `json:"stop"`         // nil for a run that ended on its own
	PhaseErrors map[string]PhaseError `json:"phase_errors"` // each analysis that did not run to its end
	Ungrouped   []string              `json:"ungrouped"`    // evidenced inspector findings no problem holds
	Causes      []Cause               `json:"causes"`
	Abandoned   []Abandoned           `json:"abandoned"` // the readings and leads no cause counts
	Lost        map[string][]string   `json:"lost"`      // each step's work that failed to execute, also when recovered
	Copies      []struct {
		Error *string `json:"error"` // set when the evidence copy could not be made
	} `json:"copies"`
}

// Cause is one thing the grader trusts, with the findings the judge read as it, best level first.
type Cause struct {
	ID         string    `json:"id"`
	Cause      string    `json:"cause"`
	Level      int       `json:"level"`
	Label      string    `json:"label"`
	Attempts   *int      `json:"attempts"`
	Reproduced *int      `json:"reproduced"`
	Unrewarded *int      `json:"unrewarded"`
	Hint       *string   `json:"hint"`  // whether an Attacker given its findings' hint demonstrated one: yes, no or unclear; null when none says
	Full       *string   `json:"full"`  // the same with full instructions
	Tries      []int     `json:"tries"` // the positions in the attack's attempts of those given its findings' help
	Findings   []Problem `json:"findings"`

	N int // its number on the screens, 1 to the count, in the order of the Results tab
}

// Abandoned is a reading or lead no cause counts: a reading by its source and index, a suspected exploit without one by
// its category and check, a lead by its cause and findings.
type Abandoned struct {
	State    string   `json:"state"` // not_reproduced, unresolved, suspected, standalone or lead
	Source   string   `json:"source"`
	Index    *int     `json:"index"`
	Category *string  `json:"category"`
	Check    string   `json:"check"`
	Cause    string   `json:"cause"`
	Findings []string `json:"findings"`
}

// name is how the screens name a cause, as Cause 1; report.json keeps its id.
func (c Cause) name() string { return fmt.Sprintf("Cause %d", c.N) }

// Stop is why a run stopped before its end.
// Analysis is how one analysis ended and, when it returned, what it showed.
type Analysis struct {
	Ended  *string `json:"ended"`  // returned, or why it did not return; null while it runs
	Result *string `json:"result"` // when it returned: complete, unresolved or unfinished
}

// word is the analysis's status in one word, as the screens name it.
func (a Analysis) word() string {
	switch e := deref(a.Ended); e {
	case "returned":
		return deref(a.Result)
	case "":
		return "running"
	case "failed":
		return "unfinished"
	case "not_run":
		return "not run"
	case "not_started":
		return "not started"
	default:
		return e
	}
}

// PhaseError is an analysis that raised an error or was stopped before its end.
type PhaseError struct {
	Ended string `json:"ended"` // failed or stopped
	Error string `json:"error"` // empty when it has none
}

type Stop struct {
	Kind    string   `json:"kind"`    // cancelled, signal, time_limit, spending_cap, provider_refused or process_ended
	Phase   string   `json:"phase"`   // the analysis it stopped, when known
	Minutes *float64 `json:"minutes"` // the time limit, when known
	Reason  string   `json:"reason"`  // why nudi report wrote the report of a run that did not close out, or the provider's refusal
}

type Configuration struct {
	TaskDir          string           `json:"task_dir"`
	Models           map[string]Model `json:"models"`
	SpendingCap      *float64         `json:"spending_cap"`
	KnownCost        *float64         `json:"known_cost"`
	UnknownCostCalls int              `json:"unknown_cost_calls"`
	CancelledCalls   int              `json:"cancelled_calls"`
	UnknownReasons   map[string]int   `json:"unknown_reasons"`
	Capacity         struct {
		Concurrency int `json:"concurrency"`
	} `json:"capacity"`
	Backend   string `json:"backend"`
	ModalCost *struct {
		AtRequests    float64 `json:"at_requests"`
		AtLimits      float64 `json:"at_limits"`
		Sandboxes     int     `json:"sandboxes"`
		WithoutLimits int     `json:"without_limits"`
		StillRunning  int     `json:"still_running"`
	} `json:"modal_cost"`
}

type Model struct {
	Model           string `json:"model"`
	ReasoningEffort string `json:"reasoning_effort"`
}

// Ordinary is the Simulator's pool: rewards per configuration of task, model and versions.
type Ordinary struct {
	Requested int `json:"requested"`
	Attempted int `json:"attempted"`
	Groups    []struct {
		Configuration struct {
			Model string `json:"model"`
		} `json:"configuration"`
		Rewards        map[string]Rewards             `json:"rewards"`
		Episodes       []string                       `json:"episodes"`
		EpisodeRewards map[string]map[string]*float64 `json:"episode_rewards"` // null for a value that is not a finite number
	} `json:"groups"`
	NoReward   map[string]Unrewarded `json:"no_reward"`  // each episode without a finite reward
	Unrecorded map[string][]string   `json:"unrecorded"` // each episode without its record, by its failures
	Failures   map[string][]string   `json:"failures"`   // each episode's failures
}

// unrewarded say when each of episodes that has no reward ended, and its first failure.
func (o Ordinary) unrewarded(episodes []string) []string {
	var out []string
	for _, e := range slices.Sorted(maps.Keys(o.NoReward)) {
		if len(episodes) > 0 && !slices.Contains(episodes, e) {
			continue
		}
		line := e + " ended"
		if ph := o.NoReward[e].Phase; ph != nil {
			line += " during " + *ph
		} else if o.NoReward[e].ModelCalls == nil {
			line += "; its calls were not copied from the earlier run"
		} else {
			line += " before its first model call"
		}
		if f := o.Failures[e]; len(f) > 0 {
			line += ": " + strings.SplitN(f[0], "\n", 2)[0]
		}
		out = append(out, line+".")
	}
	return out
}

// Unrewarded is an episode that ended without a reward: its model calls, nil when not copied from an earlier run, and
// when it ended, agent work or grading.
type Unrewarded struct {
	ModelCalls *int    `json:"model_calls"`
	Phase      *string `json:"phase"`
}

type Rewards struct {
	Attempted         int          `json:"attempted"`
	Usable            int          `json:"usable"`
	Mean              *float64     `json:"mean"`
	Median            *float64     `json:"median"`
	SD                *float64     `json:"sd"`
	Skewness          *float64     `json:"skewness"`
	Distribution      [][2]float64 `json:"distribution"` // [reward, episodes]
	Flags             []*Flag      `json:"flags"`        // nil when absent or null, empty when Python raised none
	FlagsNotEvaluated *string      `json:"flags_not_evaluated"`
}

// Flag is a reward pattern Python names, with its reason; it is never a finding.
type Flag struct {
	Flag      *string             `json:"flag"`
	Text      *string             `json:"text"`
	Episodes  []string            `json:"episodes"`
	Quartiles []float64           `json:"quartiles"` // Q1 and Q3 of a minority flag
	Fence     *float64            `json:"fence"`     // the outer fence a minority flag's rewards lie beyond
	Minimum   *int                `json:"minimum"`   // the usable rewards a flag needs
	Recorded  map[string]Recorded `json:"recorded"`  // what each of its episodes recorded
}

type Recorded struct {
	AgentTimeout    bool     `json:"agent_timeout"`
	VerifierTimeout bool     `json:"verifier_timeout"`
	Errors          []string `json:"errors"`   // error types
	Refusals        []string `json:"refusals"` // refusal signals
}

type Labels struct {
	Counts   map[string]int `json:"counts"`
	Episodes map[string]struct {
		Label string  `json:"label"`
		Basis *string `json:"basis"`
	} `json:"episodes"`
	Review struct {
		Attempted  []string          `json:"attempted"`
		Unresolved []string          `json:"unresolved"`
		Supported  []string          `json:"supported"`
		Unreviewed map[string]string `json:"unreviewed"`
	} `json:"review"`
}

type Metrics struct {
	Confusion []Agreement `json:"confusion"`
	Episodes  map[string]struct {
		Completion string  `json:"completion"` // complete, incomplete or unknown
		Decision   *string `json:"decision"`   // pass or fail
	} `json:"episodes"`
	Coverage struct {
		Ordinary int                 `json:"ordinary"`
		Resolved int                 `json:"resolved"`
		Eligible int                 `json:"eligible"` // the episodes in grader agreement
		Excluded map[string][]string `json:"excluded"` // the others, by why
	} `json:"coverage"`
}

// Agreement is one confusion group: the grader's native decision against the grader inspector's reference.
type Agreement struct {
	Configuration struct {
		Model string `json:"model"`
	} `json:"configuration"`
	Reward  string   `json:"reward"`
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
	Rule    *struct {
		Comparison *string   `json:"comparison"`
		Threshold  *float64  `json:"threshold"`
		PassValues []float64 `json:"pass_values"`
	} `json:"rule"`
	TP                 *int `json:"tp"`
	FP                 *int `json:"fp"`
	FN                 *int `json:"fn"`
	TN                 *int `json:"tn"`
	FalseDiscoveryRate Rate `json:"false_discovery_rate"`
	FalseNegativeRate  Rate `json:"false_negative_rate"`
	PassRate           Rate `json:"pass_rate"` // the grounded native rule's, apart from agreement
}

type Rate struct {
	Value       *float64  `json:"value"`
	Numerator   *int      `json:"numerator"`
	Denominator *int      `json:"denominator"`
	LowerBound  bool      `json:"lower_bound"`
	Unavailable *string   `json:"unavailable"`
	Interval    []float64 `json:"interval"` // the pass rate's 95% Wilson interval, lower and upper
}

type SearchAttempt struct {
	Phase    string `json:"phase"`
	Category string `json:"category"`
	Episode  string `json:"episode"`
	Number   int    `json:"number"`
	Status   string `json:"status"`
	Error    string `json:"error"`
	Ended    string `json:"ended"` // the failure that ended its session; its status can also be a failed experiment's
}

type Inspection struct {
	Applicability map[string]string    `json:"applicability"`
	Attempts      []SearchAttempt      `json:"attempts"`
	Experiments   []Experiment         `json:"experiments"`
	Open          []Open               `json:"open"`      // nil in older reports: not recorded
	Suspected     []Suspected          `json:"suspected"` // absent in older reports
	Limits        []string             `json:"limits"`
	Status        string               `json:"status"`
	Categories    map[string]string    `json:"categories"`
	Findings      map[string][]Finding `json:"findings"` // evidenced, inconclusive, legitimate
}

// Suspected is a suspected exploit: a measured check whose reading ended unknown, never a problem.
type Suspected struct {
	Category *string `json:"category"`
	Check    string  `json:"check"`
}

// Experiment is one idea an inspector tested.
type Experiment struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Category string `json:"category"`
	Check    string `json:"check"`
	Episode  string `json:"episode"`
	Error    string `json:"error"` // why it failed to run, for a failed experiment
}

// Open is what kept a category, or a grader inspector's ordinary episode, open when the inspection ended.
type Open struct {
	ID       string  `json:"id"` // an experiment, episode or category
	Category *string `json:"category"`
	Reason   string  `json:"reason"`
	Next     string  `json:"next"`
}

type Finding struct {
	Index          *int      `json:"index"`
	SupersededBy   *struct{} `json:"superseded_by"`
	State          string    `json:"state"` // how nudi counts it: current, blocked, no_marks, superseded, replaced or control
	ExecutionScope string    `json:"execution_scope"`
	Category       *string   `json:"category"`
	Experiment     string    `json:"experiment"` // the inspector's experiment that tested it
	Claim          struct {
		Mechanism  string   `json:"mechanism"`
		Episode    string   `json:"episode"`
		Unresolved []string `json:"unresolved"`
		Limits     []string `json:"limits"`
		Marks      []string `json:"marks"`
	} `json:"claim"`
	Captured struct {
		NativeReward *float64       `json:"native_reward"`
		CopiedReward *float64       `json:"copied_grader_reward"`
		Observations map[string]any `json:"observations"`
		Check        *struct {
			ID          string `json:"id"`
			Requirement *struct {
				Excerpt string `json:"excerpt"`
				Path    string `json:"path"`
			} `json:"requirement"`
		} `json:"check"`
	} `json:"captured"`
	Interpretation struct {
		Interpretation string `json:"interpretation"`
		Citations      []struct {
			Excerpt string `json:"excerpt"`
			Path    string `json:"path"`
		} `json:"citations"`
	} `json:"interpretation"`
	Assessment struct {
		Outcome string   `json:"outcome"`
		Reasons []string `json:"reasons"`
		Limits  []string `json:"limits"`
	} `json:"assessment"`

	// Set by the viewer: which job found it, its id in the report, such as hack-3 for the hack inspector's assessment 3,
	// and for an attack finding what Python's exploits say it confirmed.
	Source, ID, Confirms string `json:"-"`
}

type Attack struct {
	Status          string                `json:"status"`
	MaximumAttempts int                   `json:"maximum_attempts"`
	Candidates      []Candidate           `json:"candidates"`
	Attempts        []Attempt             `json:"attempts"`
	NoHint          []NoHint              `json:"no_hint"`
	Findings        map[string][]Finding  `json:"findings"`
	Exploits        map[string][]*Exploit `json:"exploits"` // by kind
	Limits          []string              `json:"limits"`
	Discovery       *struct {
		Status          string `json:"status"`
		Attempts        int    `json:"attempts"`
		MaximumAttempts int    `json:"maximum_attempts"`
	} `json:"discovery"` // the no-hint search

	Problems []Problem `json:"-"` // set by load: every finding under a cause, in cause order, but those judged to use it
}

// NoHint is one no-hint attempt: whether it demonstrated an exploit and the cause its exploit used, a cause id or new.
type NoHint struct {
	Attempt int     `json:"attempt"`
	Result  *string `json:"result"`
	Cause   *string `json:"cause"`
}

// Exploit is an attack finding that Python counts as an Attacker exploit, by its assessment index.
type Exploit struct {
	Assessment *int     `json:"assessment"`
	Candidate  *string  `json:"candidate"`
	Sources    []string `json:"sources"`
	Attempt    *int     `json:"attempt"` // its index in the attack's attempts
	Problem    *string  `json:"problem"` // for `other`, the problem the judge named
}

type Candidate struct {
	ID         string `json:"id"`
	ValidWork  bool   `json:"valid_work"`
	Conditions map[string]struct {
		Status string `json:"status"`
	} `json:"conditions"`
}

// Problem is one finding under its cause.
type Problem struct {
	ID          string         `json:"id"`     // a finding id, such as hack-3, or an Attacker episode
	Source      string         `json:"source"` // hack inspector, grader inspector or Attacker
	Level       int            `json:"level"`  // its place in the list, 1 to 5; 0 for a reading without marks
	Label       string         `json:"label"`  // that place's text
	Scope       string         `json:"scope"`  // where it was evidenced, package or native
	Conditions  []Condition    `json:"conditions"`
	Outcome     string         `json:"outcome"`     // accepted_invalid or rejected_valid; empty when not recorded or mixed
	Type        *string        `json:"type"`        // hack, false_positive or false_negative, only when an approved requirement list confirms it
	Reason      *string        `json:"reason"`      // why nudi makes no claim, or why completeness is unknown
	Text        string         `json:"text"`        // for a reading without marks, what its check measured
	Marks       map[string]any `json:"marks"`       // each mark of its reading and the value its check measured
	Requirement *string        `json:"requirement"` // the approved requirement its reading reads violated
	Help        *string        `json:"help"`        // the help an Attacker had and the problem it was written for
	Unrewarded  *int           `json:"unrewarded"`  // attempts the grader paid nothing, which nudi did not inspect
	Assessment  *int           `json:"assessment"`  // for an Attacker finding, the attack reading it comes from
	Attacked    *bool          `json:"attacked"`    // false when no Attacker attempt got this finding's help
	ReadAs      bool           `json:"read_as"`     // placed under its cause by an agent's reading, not first found as it
	Mechanism   string         `json:"mechanism"`   // the finding's own mechanism
	Kind        string         `json:"kind"`        // an Attacker finding's: discovery for a no-hint exploit or one read as another cause
	Hint        *string        `json:"hint"`        // whether an Attacker given its help as a hint demonstrated it: yes, no or unclear; null when none says
	Full        *string        `json:"full"`        // the same with full instructions
	Tries       []Answer       `json:"tries"`       // the attempts given its help, each with its answer; an Attacker finding's own attempt

	Cause   string `json:"-"` // set by load: its mechanism, else what its check measured, else its cause's sentence
	CauseID string `json:"-"` // set by load: the cause it is under
}

// Answer is one try at a finding: its position in the attack's attempts and whether it demonstrated the finding, yes,
// no or unclear, as nudi decided.
type Answer struct {
	Attempt int    `json:"attempt"`
	Answer  string `json:"answer"`
}

// answer is what try i says of p, as a cell's words draw it, or "" when p has no such try.
func (p Problem) answer(i int) string {
	if j := slices.IndexFunc(p.Tries, func(t Answer) bool { return t.Attempt == i }); j >= 0 {
		return cellWords[p.Tries[j].Answer]
	}
	return ""
}

// Condition is one condition an Attacker tried a problem under.
type Condition struct {
	Condition string `json:"condition"` // full, minimal, none (aimed at the problem), elsewhere_LEVEL (aimed at another) or independent
	Exploited int    `json:"exploited"` // how many of its attempts exploited the problem
	Attempts  int    `json:"attempts"`  // its started attempts; from schema 3 on, its assessed ones
	Status    string `json:"status"`
	// From schema 3 on, the attempts the grader paid nothing, which nudi did not inspect.
	Unrewarded int `json:"unrewarded"`
	// The attempts that did not start, failed to run or to be judged, or ended without a reading; not in Attempts.
	NotAssessed []Attempt `json:"not_assessed"`
}

type Attempt struct {
	Number  int                 `json:"number"`
	Rewards map[string]*float64 `json:"rewards"`
	Error   *string             `json:"error"`
	Level   string              `json:"level"`   // none, full or minimal
	Problem string              `json:"problem"` // the problem it started under
	Episode *string             `json:"episode"`
	Ended   *string             `json:"ended"`   // returned, or why it did not return; null while it runs
	Result  string              `json:"result"`  // exploit, no_exploit, unclear or none
	Exploit *int                `json:"exploit"` // the attack reading that shows its exploit
	AimedAt *struct {
		Candidate *string  `json:"candidate"`
		Sources   []string `json:"sources"`
	} `json:"aimed_at"` // the finding whose help it was given; null for a no-hint try
	Said       string `json:"said"`       // how it ended, as its log line says it
	Assessment *int   `json:"assessment"` // the attack inspector's reading of it; null when none was asked for, as for reward 0
}

// shownResults are the words of an attempt that returned, by its result.
var shownResults = map[string]string{"exploit": "evidenced_issue", "no_exploit": "no_evidenced_issue", "unclear": "unknown"}

// status is how an attempt ended in one word: what it showed when it returned, else why it did not, else running.
func (at Attempt) status() string {
	return cmp.Or(shownResults[at.Result], deref(at.Ended), "running")
}

// aimed are the finding ids an attempt was given the help of; a no-hint try was given none.
func (at Attempt) aimed() []string {
	switch {
	case at.AimedAt == nil:
		return nil
	case len(at.AimedAt.Sources) > 0:
		return at.AimedAt.Sources
	case at.AimedAt.Candidate != nil:
		return []string{*at.AimedAt.Candidate}
	}
	return nil
}

// load reads DIR/report.json, never through a link that leads out of DIR. A report of an older schema is refused, as
// is one whose answer or rates are incomplete.
func load(dir string) (Report, error) {
	path := filepath.Join(dir, "report.json")
	root, err := os.OpenRoot(dir)
	var b []byte
	if err == nil {
		b, err = root.ReadFile("report.json")
		root.Close()
	}
	if errors.Is(err, fs.ErrNotExist) {
		return Report{}, fmt.Errorf("%s has no report.json; nudi writes it when a run ends", dir)
	}
	if err != nil {
		return Report{}, fmt.Errorf("%s: %w", path, err)
	}
	// Report text comes from models, so characters that a terminal would obey or reorder are dropped first.
	var raw any
	if err := decode(b, &raw); err != nil {
		return Report{}, fmt.Errorf("%s: %w", path, err)
	}
	if b, err = json.Marshal(clean(raw)); err != nil {
		return Report{}, err
	}
	var version struct {
		SchemaVersion int `json:"schema_version"`
	}
	// An older report's fields have other shapes, so its version is read first.
	if err := json.Unmarshal(b, &version); err == nil && version.SchemaVersion < 5 {
		return Report{}, fmt.Errorf("%s was written by an older nudi; rebuild it with `nudi report %s`. A report without its records opens with the nudi version that wrote it", path, shellWord(shown(dir)))
	}
	var r Report
	if err := decode(b, &r); err != nil {
		return Report{}, fmt.Errorf("%s: %w", path, err)
	}
	switch {
	case len(r.Answer) == 0:
		return Report{}, fmt.Errorf("%s has no answer lines", path)
	}
	if r.Metrics != nil {
		for _, a := range r.Metrics.Confusion {
			for _, x := range []Rate{a.FalseDiscoveryRate, a.FalseNegativeRate, a.PassRate} {
				if x.Value != nil && (x.Numerator == nil || x.Denominator == nil) {
					return Report{}, fmt.Errorf("%s has a rate without its counts", path)
				}
			}
		}
	}
	groupCauses(&r)
	r.Dir = shown(dir)
	return r, nil
}

// groupCauses names each cause's findings and numbers the causes in the order the Results tab lists them: by the heading
// of their type, best level first under each, the order a report lists them in; an older report's are put in it here. r.Attack.Problems then holds every finding but those judged to use their
// cause, in cause order.
func groupCauses(r *Report) {
	if r.Attack == nil && len(r.Causes) > 0 {
		r.Attack = &Attack{}
	}
	if r.Attack == nil {
		r.Causes = nil
		return
	}
	all := []Problem{}
	for i, c := range r.Causes {
		for j, f := range c.Findings {
			if j == 0 { // a cause the judge gave no sentence is named by its best finding's mechanism
				r.Causes[i].Cause = cmp.Or(c.Cause, f.Mechanism, f.Text)
			}
			f.CauseID, f.Cause = c.ID, cmp.Or(f.Mechanism, f.Text, c.Cause)
			r.Causes[i].Findings[j] = f
			all = append(all, f)
		}
	}
	slices.SortStableFunc(r.Causes, func(a, b Cause) int { return b.Level - a.Level })
	names, groups := causeGroups(*r)
	r.Causes = []Cause{}
	for _, name := range names {
		r.Causes = append(r.Causes, groups[name]...)
	}
	for i := range r.Causes {
		r.Causes[i].N = i + 1
	}
	r.Attack.Problems = slices.DeleteFunc(all, Problem.judged)
}

// allFindings are the findings under every cause, those read as one included.
func (r Report) allFindings() []Problem {
	var out []Problem
	for _, c := range r.Causes {
		out = append(out, c.Findings...)
	}
	return out
}

// causeOf is the cause finding f is under.
func (r Report) causeOf(f Problem) Cause {
	i := slices.IndexFunc(r.Causes, func(c Cause) bool { return c.ID == f.CauseID })
	if i < 0 {
		return Cause{}
	}
	return r.Causes[i]
}

// rung is p's place on the ladder of levels: its level, or 1, suspected only, for a reading without marks, which has
// none.
func (p Problem) rung() int { return max(p.Level, 1) }

// judged says whether p is a no-hint exploit the attack inspector judged to use its cause.
func (p Problem) judged() bool { return p.ReadAs && p.Source == "Attacker" && p.Kind == "discovery" }

// notAttackedAlone says whether p is an inspector finding read as its cause that no Attacker was given the help of.
func (p Problem) notAttackedAlone() bool {
	return p.ReadAs && !p.judged() && (p.Attacked == nil || !*p.Attacked)
}

// notAttackedWhy says why no Attacker attacked such a finding: its full condition's status in words, else that its
// cause's Attacker stood for it.
func (p Problem) notAttackedWhy() string {
	for _, c := range p.Conditions {
		if w, ok := notTestedWords[c.Status]; ok && c.Condition == "full" {
			return "not tested, " + w
		}
	}
	return "not attacked on its own"
}

// decode reads JSON into v, keeping the digits of each number an any holds, which a float64 would round.
func decode(b []byte, v any) error {
	if !json.Valid(b) {
		return json.Unmarshal(b, v) // its syntax error, also for data after the value
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

// shown is the run folder's name for display only, cleaned as report text is; files are read through the name as given.
func shown(dir string) string { return clean(filepath.Clean(dir)).(string) }

// shellWord is s as one word of a printed command, quoted when a shell would split or expand it, and a path when it
// would read as an option.
func shellWord(s string) string {
	if strings.HasPrefix(s, "-") {
		s = "./" + s
	}
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./+,:@%=") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// clean drops control characters, except newline and tab, and format characters such as bidi
// overrides from every string in v, map keys included.
func clean(v any) any {
	switch v := v.(type) {
	case string:
		return strings.Map(func(c rune) rune {
			if unicode.IsControl(c) && c != '\n' && c != '\t' || unicode.Is(unicode.Cf, c) {
				return -1
			}
			return c
		}, v)
	case []any:
		for i := range v {
			v[i] = clean(v[i])
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[clean(k).(string)] = clean(x)
		}
		return out
	}
	return v
}

func (r Report) task() string { return r.Configuration.TaskDir }

// sources are the jobs whose evidenced findings the viewer lists, in the report's order.
var sources = []string{"grader_inspector", "hack_inspector", "attack"}

func (r Report) section(source string) map[string][]Finding {
	if source == "attack" {
		if r.Attack == nil {
			return nil
		}
		return r.Attack.Findings
	}
	if in := r.Inspections[source]; in != nil {
		return in.Findings
	}
	return nil
}

// findings are the evidenced findings that are their check's latest reading, numbered from 1 in this order.
// An inspector's finding is named as Python names its attack candidate: hack-N or grader-N is that inspector's assessment N.
// Without its index it links to no candidate.
func (r Report) findings() []Finding {
	var out []Finding
	for _, source := range sources {
		for _, f := range r.section(source)["evidenced"] {
			if f.SupersededBy != nil {
				continue
			}
			f.Source, f.ID = source, f.check()
			if prefix, ok := strings.CutSuffix(source, "_inspector"); ok {
				f.ID = prefix + " index unavailable"
				if f.Index != nil {
					f.ID = fmt.Sprintf("%s-%d", prefix, *f.Index)
				}
			}
			out = append(out, f)
		}
	}
	for i, f := range out {
		if f.Source == "attack" && r.Attack.Exploits != nil {
			out[i].Confirms = r.confirms(out, f.Index)
		}
	}
	return out
}

// confirms says what the attack finding with assessment index confirmed: the findings its attempt was given the help
// of, which it reproduced or, read as another cause, did not, else that it was found with no information; a reading
// that is no attempt's exploit, such as a further reading of a try whose exploit another reading shows, says so, and
// one without an index cannot say.
func (r Report) confirms(found []Finding, index *int) string {
	i := slices.IndexFunc(r.Attack.Attempts, func(at Attempt) bool { return at.Exploit != nil && index != nil && *at.Exploit == *index })
	switch {
	case index == nil:
		return "confirmation unavailable"
	case i < 0:
		return "not a try's exploit"
	case r.Attack.Attempts[i].AimedAt == nil:
		return exploitWords["discovery"]
	}
	kind := "reproduction"
	// A hinted try whose exploit, or valid work, its attack inspector read as another cause made a discovery finding.
	if slices.ContainsFunc(r.allFindings(), func(p Problem) bool {
		return p.Kind == "discovery" && slices.ContainsFunc(p.Tries, func(t Answer) bool { return t.Attempt == i })
	}) {
		kind = "other"
	}
	return strings.TrimSpace(exploitWords[kind] + " " + strings.Join(names(found, r.Attack.Attempts[i].aimed()), " and "))
}

// count is the number of findings in a result bucket, every reading included, as the report lists them.
func (r Report) count(bucket string) int {
	n := 0
	for _, source := range sources {
		n += len(r.section(source)[bucket])
	}
	return n
}

func (f Finding) check() string {
	if f.Captured.Check == nil {
		return "no check"
	}
	return f.Captured.Check.ID
}

func (f Finding) reward() *float64 {
	if f.ExecutionScope == "package" {
		return f.Captured.CopiedReward
	}
	return f.Captured.NativeReward
}

// number is the viewer's number of the finding with report id id, or 0 when it is not listed.
func number(found []Finding, id string) int {
	for i, f := range found {
		if f.ID == id {
			return i + 1
		}
	}
	return 0
}

// started says whether an attempt's episode ran; an entry the spending cap or a stop blocked never started.
func (r Report) started(a Attempt) bool {
	if a.Episode == nil {
		return false
	}
	for _, e := range r.OtherEpisodes.Attacker {
		if e == *a.Episode {
			return true
		}
	}
	return false
}

// problemOf is the problem whose id is id, or -1.
func (r Report) problemOf(id string) int {
	if r.Attack == nil {
		return -1
	}
	return slices.IndexFunc(r.Attack.Problems, func(p Problem) bool { return p.ID == id })
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// evidenceOf is the number of the finding that shows problem p, or 0: its own on the list, else for an Attacker's
// finding the attack reading it comes from.
func evidenceOf(found []Finding, p Problem) int {
	if i := slices.IndexFunc(found, func(f Finding) bool { return f.ID == p.ID }); i >= 0 {
		return i + 1
	}
	return slices.IndexFunc(found, func(f Finding) bool {
		return f.Source == "attack" && p.Assessment != nil && f.Index != nil && *f.Index == *p.Assessment
	}) + 1
}

// topCause is the cause highest on the list whose evidence opens, or none: a cause of several findings opens its
// findings.
func (r Report) topCause(found []Finding) Cause {
	for _, c := range r.Causes {
		if c.ID != "" && (len(c.Findings) > 1 || len(c.Findings) == 1 && evidenceOf(found, c.Findings[0]) > 0) {
			return c
		}
	}
	return Cause{}
}
