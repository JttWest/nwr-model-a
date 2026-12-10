package engine

import (
	"strconv"
	"strings"
	"time"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

// Configuration parameters. Real ones do something; stored ones (DateStyle,
// TimeZone) have no date types to lie about; read-only ones report facts.
// Unknown single names are 42704, dotted custom names are stored, and
// settings that would be a lie (standard_conforming_strings=off,
// row_security=off) are refused.
type gucDef struct {
	def      string
	readonly bool
	kind     string // "", "bool", "timeout", "isolation", "int"
}

var gucRegistry = map[string]gucDef{
	"statement_timeout":                   {def: "0", kind: "timeout"},
	"lock_timeout":                        {def: "0", kind: "timeout"},
	"idle_in_transaction_session_timeout": {def: "0", kind: "timeout"},
	"application_name":                    {def: ""},
	"client_min_messages":                 {def: "notice"},
	"client_encoding":                     {def: "UTF8"},
	"datestyle":                           {def: "ISO, MDY"},
	"intervalstyle":                       {def: "postgres"},
	"timezone":                            {def: "UTC"},
	"extra_float_digits":                  {def: "1", kind: "int"},
	"search_path":                         {def: `"$user", public`},
	"default_transaction_isolation":       {def: "read committed", kind: "isolation"},
	"default_transaction_read_only":       {def: "off", kind: "bool"},
	"default_transaction_deferrable":      {def: "off", kind: "bool"},
	"enable_seqscan":                      {def: "on", kind: "bool"},
	"enable_indexscan":                    {def: "on", kind: "bool"},
	"enable_hashjoin":                     {def: "on", kind: "bool"},
	"row_security":                        {def: "on", kind: "bool"},
	"standard_conforming_strings":         {def: "on", kind: "bool"},
	"check_function_bodies":               {def: "on", kind: "bool"},
	"transaction_isolation":               {kind: "isolation"},
	"transaction_read_only":               {kind: "bool"},
	"server_version":                      {readonly: true},
	"server_version_num":                  {readonly: true},
	"server_encoding":                     {readonly: true},
	"integer_datetimes":                   {readonly: true},
	"max_identifier_length":               {readonly: true},
	"is_superuser":                        {readonly: true},
	"session_authorization":               {readonly: true},
	"in_hot_standby":                      {readonly: true},
	"port":                                {readonly: true},
	"block_size":                          {readonly: true},
	"privdb_version":                      {readonly: true},
}

// reportedGUCs are sent as ParameterStatus at startup and on change.
var reportedGUCs = []string{
	"server_version", "server_encoding", "client_encoding",
	"standard_conforming_strings", "integer_datetimes", "datestyle",
	"intervalstyle", "timezone", "is_superuser", "session_authorization",
	"application_name", "default_transaction_read_only", "in_hot_standby",
}

// ParameterStatus returns the startup report set with PostgreSQL's exact
// parameter name casing.
func (s *Session) ParameterStatus() [][2]string {
	names := map[string]string{
		"datestyle": "DateStyle", "intervalstyle": "IntervalStyle", "timezone": "TimeZone",
	}
	var out [][2]string
	for _, name := range reportedGUCs {
		v, _ := s.gucGet(name)
		display := names[name]
		if display == "" {
			display = name
		}
		out = append(out, [2]string{display, v})
	}
	return out
}

func (s *Session) gucGet(name string) (string, bool) {
	name = strings.ToLower(name)
	switch name {
	case "server_version":
		return "15.0", true
	case "server_version_num":
		return "150000", true
	case "server_encoding":
		return "UTF8", true
	case "integer_datetimes":
		return "on", true
	case "max_identifier_length":
		return "63", true
	case "is_superuser":
		if p := s.db.policy.Load().byID[s.principalID]; p != nil && p.Super {
			return "on", true
		}
		return "off", true
	case "session_authorization":
		return s.username, true
	case "in_hot_standby":
		return onOff(s.db.isReplica()), true
	case "block_size":
		return "8192", true
	case "privdb_version":
		return Version, true
	case "transaction_isolation":
		if s.txn != nil {
			return s.txn.isolation, true
		}
		return s.gucs["default_transaction_isolation"], true
	case "transaction_read_only":
		if s.txn != nil {
			return onOff(s.txn.readOnly), true
		}
		return s.gucs["default_transaction_read_only"], true
	}
	if s.txn != nil && s.txn.localGucs != nil {
		if v, ok := s.txn.localGucs[name]; ok {
			return v, true
		}
	}
	if v, ok := s.gucs[name]; ok {
		return v, true
	}
	if _, ok := gucRegistry[name]; ok {
		return "", true
	}
	return "", false
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func (s *Session) gucBool(name string) bool {
	v, _ := s.gucGet(name)
	return v == "on"
}

// StatementTimeout is the session's statement timeout, 0 = none.
func (s *Session) StatementTimeout() time.Duration {
	v, _ := s.gucGet("statement_timeout")
	d, _ := parseTimeout(v)
	return d
}

func parseTimeout(v string) (time.Duration, error) {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return 0, pgerr.New(pgerr.InvalidParameterValue, "invalid value for parameter")
	}
	// Bare integer = milliseconds; otherwise a unit suffix.
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 0 {
			return 0, pgerr.New(pgerr.InvalidParameterValue, "timeout cannot be negative")
		}
		return time.Duration(n) * time.Millisecond, nil
	}
	units := []struct {
		suffix string
		d      time.Duration
	}{
		{"ms", time.Millisecond}, {"s", time.Second}, {"min", time.Minute},
		{"h", time.Hour}, {"d", 24 * time.Hour}, {"us", time.Microsecond},
	}
	for _, u := range units {
		if num, ok := strings.CutSuffix(v, u.suffix); ok {
			n, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
			if err != nil || n < 0 {
				break
			}
			return time.Duration(n * float64(u.d)), nil
		}
	}
	return 0, pgerr.New(pgerr.InvalidParameterValue, "invalid value for parameter: %q", v)
}

func normalizeBool(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "yes", "1", "t", "y":
		return "on", true
	case "off", "false", "no", "0", "f", "n":
		return "off", true
	}
	return "", false
}

func normalizeIsolation(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "read uncommitted", "read committed":
		return "read committed", true
	case "repeatable read":
		return "repeatable read", true
	case "serializable":
		return "serializable", true
	}
	return "", false
}

// gucSet validates and stores one parameter. Local sets live in the txn.
func (s *Session) gucSet(name, value string, local bool) error {
	name = strings.ToLower(name)
	def, known := gucRegistry[name]
	if !known {
		if strings.Contains(name, ".") {
			s.storeGUC(name, value, local)
			return nil
		}
		return pgerr.New(pgerr.UndefinedObject, "unrecognized configuration parameter %q", name)
	}
	if def.readonly {
		return pgerr.New("55P02", "parameter %q cannot be changed", name)
	}
	switch def.kind {
	case "bool":
		v, ok := normalizeBool(value)
		if !ok {
			return pgerr.New(pgerr.InvalidParameterValue, "parameter %q requires a Boolean value", name)
		}
		value = v
	case "timeout":
		d, err := parseTimeout(value)
		if err != nil {
			return err
		}
		value = strconv.FormatInt(d.Milliseconds(), 10)
	case "isolation":
		v, ok := normalizeIsolation(value)
		if !ok {
			return pgerr.New(pgerr.InvalidParameterValue, "invalid transaction isolation level %q", value)
		}
		value = v
	case "int":
		if _, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err != nil {
			return pgerr.New(pgerr.InvalidParameterValue, "parameter %q requires an integer", name)
		}
	}
	switch name {
	case "row_security":
		if value == "off" {
			return pgerr.Unsupported("row_security=off (policies are not optional here)")
		}
	case "standard_conforming_strings":
		if value == "off" {
			return pgerr.Unsupported("standard_conforming_strings=off")
		}
	case "search_path":
		ok := false
		for part := range strings.SplitSeq(value, ",") {
			part = strings.Trim(strings.TrimSpace(part), `"`)
			if part == "public" || part == "$user" || part == "pg_catalog" {
				ok = true
			}
			// Unknown schemas are accepted and ignored, as PostgreSQL;
			// resolution is always public + virtual pg_catalog.
		}
		_ = ok
	case "timezone":
		if value != "UTC" && value != "Etc/UTC" && value != "GMT" {
			return pgerr.Unsupported("TimeZone " + value + " (timestamps are UTC in v1)")
		}
		value = "UTC"
	case "client_encoding":
		if !strings.EqualFold(value, "UTF8") && !strings.EqualFold(value, "UTF-8") {
			return pgerr.Unsupported("client encoding " + value + " (UTF8 only)")
		}
		value = "UTF8"
	case "transaction_isolation", "transaction_read_only":
		if s.txn == nil || s.txn.started {
			return pgerr.New(pgerr.ActiveSQLTransaction,
				"%s can only be set before any query in a transaction", name)
		}
		if name == "transaction_isolation" {
			s.txn.isolation = value
		} else {
			s.txn.readOnly = value == "on" || s.db.isReplica()
		}
		return nil
	}
	s.storeGUC(name, value, local)
	return nil
}

func (s *Session) storeGUC(name, value string, local bool) {
	if local && s.txn != nil {
		if s.txn.localGucs == nil {
			s.txn.localGucs = map[string]string{}
		}
		s.txn.localGucs[name] = value
		return
	}
	s.gucs[name] = value
}

// ValidateStartup rejects unknown startup keys and invalid GUC values, and
// expands options=-c key=value. Silently dropping a client's
// statement_timeout is how timeouts become fictional.
func ValidateStartup(params map[string]string) error {
	if opts := params["options"]; opts != "" {
		// Split on -c/-- boundaries so values may contain spaces
		// (application_name=my app).
		var fields []string
		rest := strings.TrimSpace(opts)
		for rest != "" {
			if strings.HasPrefix(rest, "-c ") || strings.HasPrefix(rest, "-c\t") {
				rest = strings.TrimSpace(rest[2:])
			} else if strings.HasPrefix(rest, "-c") {
				rest = rest[2:]
			} else if strings.HasPrefix(rest, "--") {
				rest = rest[2:]
			} else {
				return pgerr.New(pgerr.InvalidParameterValue, "invalid startup option %q", rest)
			}
			end := len(rest)
			for _, marker := range []string{" -c ", " -c", " --"} {
				if i := strings.Index(rest, marker); i >= 0 && i < end {
					end = i
				}
			}
			fields = append(fields, strings.TrimSpace(rest[:end]))
			rest = strings.TrimSpace(rest[end:])
		}
		for _, f := range fields {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				return pgerr.New(pgerr.InvalidParameterValue, "invalid startup option %q", f)
			}
			params[strings.ToLower(k)] = v
		}
		delete(params, "options")
	}
	probe := &Session{gucs: map[string]string{}}
	for k, v := range params {
		k = strings.ToLower(k)
		switch k {
		case "user", "database", "replication":
			continue
		}
		if _, ok := gucRegistry[k]; !ok && !strings.Contains(k, ".") {
			return pgerr.New(pgerr.UndefinedObject, "unrecognized configuration parameter %q", k)
		}
		if def := gucRegistry[k]; def.readonly {
			continue
		}
		if k == "transaction_isolation" {
			params["default_transaction_isolation"] = v
			delete(params, k)
			k = "default_transaction_isolation"
		}
		if k == "transaction_read_only" {
			params["default_transaction_read_only"] = v
			delete(params, k)
			k = "default_transaction_read_only"
		}
		if err := probe.gucSet(k, v, false); err != nil {
			return err
		}
	}
	return nil
}

// GUC exposes one parameter to the wire (notice filtering).
func (s *Session) GUC(name string) (string, bool) { return s.gucGet(name) }
