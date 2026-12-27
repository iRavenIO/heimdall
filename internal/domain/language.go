package domain

import "regexp"

var languageTag = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8}){0,4}$`)

// ValidLanguage tells whether a text looks like the tag of a language, such as fr or pt-BR.
func ValidLanguage(tag string) bool { return languageTag.MatchString(tag) }
