package types

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

// Timestamps are int64 microseconds since the Unix epoch, always UTC.
// timestamp (without tz) is stored the same way and reported as
// timestamptz — a stated deviation; session TimeZone does not shift
// stored values. Binary wire format converts to PostgreSQL's epoch
// (2000-01-01) in the wire codec.

const pgEpochMicros = 946684800_000_000 // 2000-01-01T00:00:00Z in Unix micros

// PGEpochMicros is exported for the wire binary codec.
const PGEpochMicros = pgEpochMicros

func FormatTimestamp(micros int64) string {
	t := time.UnixMicro(micros).UTC()
	s := t.Format("2006-01-02 15:04:05.999999")
	return s + "+00"
}

func ParseTimestamp(s string) (Value, error) {
	orig := s
	s = strings.TrimSpace(s)
	if s == "now" || s == "today" {
		// Resolved by caller context in PostgreSQL; here, wall clock UTC.
		now := time.Now().UTC()
		if s == "today" {
			now = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		}
		return Timestamp(now.UnixMicro()), nil
	}
	layouts := []string{
		"2006-01-02 15:04:05.999999-07", "2006-01-02 15:04:05.999999-07:00",
		"2006-01-02 15:04:05.999999Z07:00", time.RFC3339Nano,
		"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999", "2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999 -07:00", "2006-01-02 15:04 -07",
		"2006-01-02 15:04", "2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return Timestamp(t.UTC().UnixMicro()), nil
		}
	}
	return Null, pgerr.New(pgerr.InvalidTextRepr,
		"invalid input syntax for type timestamp with time zone: %q", orig)
}

// ParseInterval handles PostgreSQL's common interval spellings:
// '1 day', '2 hours 30 minutes', '1 mon', '1 year 2 mons 3 days 04:05:06'.
func ParseInterval(s string) (Value, error) {
	orig := s
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(s)))
	if len(fields) == 0 {
		return Null, pgerr.New(pgerr.InvalidTextRepr, "invalid input syntax for type interval: %q", orig)
	}
	var months int32
	var micros int64
	unitMicros := map[string]int64{
		"usec": 1, "usecs": 1, "microsecond": 1, "microseconds": 1,
		"msec": 1000, "msecs": 1000, "millisecond": 1000, "milliseconds": 1000,
		"second": 1e6, "seconds": 1e6, "sec": 1e6, "secs": 1e6,
		"minute": 60e6, "minutes": 60e6, "min": 60e6, "mins": 60e6,
		"hour": 3600e6, "hours": 3600e6, "hr": 3600e6, "hrs": 3600e6,
		"day": 86400e6, "days": 86400e6, "week": 7 * 86400e6, "weeks": 7 * 86400e6,
	}
	for i := 0; i < len(fields); i++ {
		if strings.Contains(fields[i], ":") {
			parts := strings.Split(fields[i], ":")
			if len(parts) < 2 || len(parts) > 3 {
				return Null, pgerr.New(pgerr.InvalidTextRepr, "invalid input syntax for type interval: %q", orig)
			}
			sign := int64(1)
			var total int64
			for j, part := range parts {
				n, err := strconv.ParseFloat(part, 64)
				if err != nil {
					return Null, pgerr.New(pgerr.InvalidTextRepr, "invalid input syntax for type interval: %q", orig)
				}
				if j == 0 && n < 0 {
					sign = -1
					n = -n
				}
				scale := []int64{3600e6, 60e6, 1e6}[j]
				total += int64(n * float64(scale))
			}
			micros += sign * total
			continue
		}
		n, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || i+1 >= len(fields) {
			return Null, pgerr.New(pgerr.InvalidTextRepr, "invalid input syntax for type interval: %q", orig)
		}
		i++
		if n > 1e6 || n < -1e6 {
			return Null, pgerr.New(pgerr.NumericOutOfRange, "interval field value out of range")
		}
		switch fields[i] {
		case "year", "years":
			months += int32(n * 12)
		case "mon", "mons", "month", "months":
			months += int32(n)
		default:
			scale, ok := unitMicros[fields[i]]
			if !ok {
				return Null, pgerr.New(pgerr.InvalidTextRepr, "invalid input syntax for type interval: %q", orig)
			}
			micros += int64(n * float64(scale))
		}
	}
	return Value{Kind: KindInterval, I: micros, Months: months}, nil
}

func FormatInterval(v Value) string {
	var parts []string
	if v.Months != 0 {
		parts = append(parts, fmt.Sprintf("%d mons", v.Months))
	}
	micros := v.I
	days := micros / 86400e6
	micros %= 86400e6
	if days != 0 {
		parts = append(parts, fmt.Sprintf("%d days", days))
	}
	if micros != 0 || len(parts) == 0 {
		sign := ""
		if micros < 0 {
			sign, micros = "-", -micros
		}
		parts = append(parts, fmt.Sprintf("%s%02d:%02d:%02d.%06d", sign,
			micros/3600e6, micros/60e6%60, micros/1e6%60, micros%1e6))
		parts[len(parts)-1] = strings.TrimRight(strings.TrimRight(parts[len(parts)-1], "0"), ".")
	}
	return strings.Join(parts, " ")
}

// AddInterval shifts a timestamp by months (calendar) then micros.
func AddInterval(ts int64, iv Value, sign int64) int64 {
	t := time.UnixMicro(ts).UTC()
	months := int(sign * int64(iv.Months))
	// Calendar months with day clamping, as PostgreSQL: Jan 31 + 1 mon
	// is Feb 28, not Mar 3 (Go AddDate normalizes the other way).
	year := t.Year() + (int(t.Month())-1+months)/12
	month := time.Month((int(t.Month())-1+months)%12 + 1)
	if month <= 0 {
		month += 12
		year--
	}
	last := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	day := min(t.Day(), last)
	t = time.Date(year, month, day, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
	return t.UnixMicro() + sign*iv.I
}
