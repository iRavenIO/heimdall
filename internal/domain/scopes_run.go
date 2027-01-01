package domain

import (
	"slices"
	"strings"
)

const (
	// RunIssue lets the key of a service make credentials for its runs, and a run for the runs that it starts.
	RunIssue = "heimdall.run.issue"
	// forRuns stands before a scope that a key may give to its runs. The key itself cannot use the scope.
	forRuns = "run:"
)

// RunScopes are the scopes that the credential of a run may hold: what a user can allow another application, saga.ingest,
// and a ceiling for what the run itself spends. None of them reaches the members, the keys or the configuration.
func RunScopes() []string {
	out := slices.Concat(productScopes, []string{"saga.ingest", "huginn.ceiling.run", RunIssue}, declaredWhere(func(e DeclaredScope) bool { return e.UserKey }))
	slices.Sort(out)
	return slices.Compact(out)
}

// forRun returns the roles that may give a key the right to pass the scope on to its runs. Such a key acts for every user who
// starts a run, so only an owner or an administrator gives it.
func forRun(scope string) ([]string, bool) {
	passed, ok := strings.CutPrefix(scope, forRuns)
	return []string{RoleOwner, RoleAdmin}, ok && slices.Contains(RunScopes(), passed)
}

// PassedOn are the scopes that a key with these scopes may give to its runs.
func PassedOn(held []string) (out []string) {
	for _, scope := range held {
		if _, ok := forRun(scope); ok {
			out = append(out, strings.TrimPrefix(scope, forRuns))
		}
	}
	return out
}

// Covers tells whether a list opens the scope: it holds the scope, or the scope without the one thing that it names.
func Covers(held []string, scope string) bool {
	whole, _, _ := strings.Cut(scope, ":")
	return slices.Contains(held, scope) || slices.Contains(held, whole)
}
