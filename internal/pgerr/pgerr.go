// Package pgerr is the one error type that crosses every layer of privdb.
//
// Any error a client can see is a *pgerr.Error carrying a PostgreSQL
// SQLSTATE, so the wire layer never has to guess a code from a string and
// the engine never formats protocol bytes. Internal (non-client) failures
// stay plain Go errors; the wire layer maps those to XX000 and logs them.
package pgerr

import (
	"errors"
	"fmt"
)

// SQLSTATE codes used by privdb. Kept to codes PostgreSQL actually raises
// for the same condition, so drivers that branch on SQLSTATE behave.
const (
	SyntaxError            = "42601"
	UndefinedTable         = "42P01"
	UndefinedColumn        = "42703"
	UndefinedObject        = "42704"
	UndefinedFunction      = "42883"
	DuplicateTable         = "42P07"
	DuplicateObject        = "42710"
	DuplicateColumn        = "42701"
	AmbiguousColumn        = "42702"
	InvalidTableDefinition = "42P16"
	InsufficientPrivilege  = "42501"
	InvalidPassword        = "28P01"
	InvalidAuthorization   = "28000"
	NotNullViolation       = "23502"
	UniqueViolation        = "23505"
	CheckViolation         = "23514"
	InvalidTextRepr        = "22P02"
	NumericOutOfRange      = "22003"
	DivisionByZero         = "22012"
	DatatypeMismatch       = "42804"
	InvalidParameterValue  = "22023"
	SerializationFailure   = "40001"
	FailedSQLTransaction   = "25P02"
	NoActiveSQLTransaction = "25P01"
	ActiveSQLTransaction   = "25001"
	ReadOnlySQLTransaction = "25006"
	FeatureNotSupported    = "0A000"
	InvalidPreparedStmt    = "26000"
	InvalidCursorName      = "34000"
	TooManyConnections     = "53300"
	QueryCanceled          = "57014"
	DependentObjectsExist  = "2BP01"
	ProtocolViolation      = "08P01"
	InternalError          = "XX000"
	ObjectNotInPrereqState = "55000"
	InvalidName            = "42602"
	StringTooLong          = "22001"
	DuplicatePreparedStmt  = "42P05"
	DuplicateCursor        = "42P03"
	BindParameterMismatch  = "08P01"
	UndefinedParameter     = "42P02"
	InvalidConfigParameter = "22023"
)

// Error is a client-visible database error.
type Error struct {
	Code    string // SQLSTATE, always set
	Message string // primary message, PostgreSQL phrasing where practical
	Detail  string // optional; must never contain row values the caller may not see
	Hint    string // optional
	Pos     int    // 1-based character position in the query string, 0 = unknown
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s (%s)", e.Code, e.Message, e.Detail)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// New builds an Error with a formatted message.
func New(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// WithDetail returns a copy with Detail set.
func (e *Error) WithDetail(format string, args ...any) *Error {
	c := *e
	c.Detail = fmt.Sprintf(format, args...)
	return &c
}

// WithHint returns a copy with Hint set.
func (e *Error) WithHint(format string, args ...any) *Error {
	c := *e
	c.Hint = fmt.Sprintf(format, args...)
	return &c
}

// WithPos returns a copy with Pos set.
func (e *Error) WithPos(pos int) *Error {
	c := *e
	c.Pos = pos
	return &c
}

// As extracts a *Error from err's chain, or nil.
func As(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return nil
}

// CodeOf returns err's SQLSTATE, or XX000 for non-pgerr errors.
func CodeOf(err error) string {
	if e := As(err); e != nil {
		return e.Code
	}
	return InternalError
}

// Unsupported is the honest answer for SQL outside the implemented subset:
// a clear 0A000 naming the construct, never a silent wrong result.
func Unsupported(what string) *Error {
	return New(FeatureNotSupported, "%s is not supported by privdb", what)
}
