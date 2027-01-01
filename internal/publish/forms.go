package publish

// The numbers of the forms of what this package publishes (forms.txt).
const (
	UserForm   = 1
	GroupsForm = 1
	// KeyForm is the form of the record of a key. The record carries no number: one without is of form 1.
	KeyForm = 1
	// SigningForm is the form of the record of a signing key, which the record carries as v (signing.Form of odin).
	SigningForm = 1
)
