package domain

import "github.com/iRavenIO/odin/pkg/errs"

// Heimdall's codes. Every package that answers with one imports this package.
func init() {
	errs.Register("invalid_credentials", 401, "The address, the password or the code is wrong.")
	errs.Register("invalid_grant", 401, "The code or the refresh token is wrong, used or expired.")
	errs.Register("second_factor_required", 401, "The sign-in waits for the second factor.")
	errs.Register("email_not_verified", 403, "The sign-in waits for the address to be verified.")
	errs.Register("new_password_required", 403, "Somebody else set this password. Choose your own on the sign-in page of this installation.")
	errs.Register("password_required", 403, "The password of the account is asked for.")
	errs.Register("registration_closed", 403, "Registration is closed.")
	errs.Register("domain_not_allowed", 403, "The address's domain is not allowed.")
	errs.Register("direct_signin_not_allowed", 403, "This client may use only the OpenID Connect routes.")
	errs.Register("transaction_expired", 410, "The sign-in took too long. Start again.")
	errs.Register("email_taken", 409, "Another account has this address.")
	errs.Register("owner_exists", 409, "The installation already has an owner.")
	errs.Register("last_signin_method", 409, "The last way to sign in cannot be removed or switched off.")
	errs.Register("in_use", 409, "It is in use and cannot be removed.")
	errs.Register("provider_unavailable", 502, "The sign-in provider does not answer.")
}
