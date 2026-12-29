package sbx

import (
	"fmt"
	"strings"
	"time"
)

// windowsToIANATimezones maps the Windows timezone IDs returned by the
// system timezone APIs to IANA names used by Linux, WSL, Chromium and Go.
// Keys are lower-cased and trimmed so callers do not need exact registry
// casing.
var windowsToIANATimezones = map[string]string{
	"utc": "UTC",

	// Americas
	"eastern standard time":        "America/New_York",
	"eastern daylight time":        "America/New_York",
	"central standard time":        "America/Chicago",
	"central daylight time":        "America/Chicago",
	"mountain standard time":       "America/Denver",
	"mountain daylight time":       "America/Denver",
	"pacific standard time":        "America/Los_Angeles",
	"pacific daylight time":        "America/Los_Angeles",
	"alaska standard time":         "America/Anchorage",
	"alaskan standard time":        "America/Anchorage",
	"canada central standard time": "America/Winnipeg",
	"canada eastern standard time": "America/Toronto",
	"atlantic standard time":       "America/Halifax",
	"newfoundland standard time":   "America/St_Johns",
	"argentina standard time":      "America/Argentina/Buenos_Aires",
	"brazil east standard time":    "America/Sao_Paulo",
	"brazil west standard time":    "America/Manaus",
	"chile standard time":          "America/Santiago",
	"mexico standard time":         "America/Mexico_City",

	// Europe and Africa
	"gmt standard time":                 "Europe/London",
	"greenwich mean time":               "Europe/London",
	"central european standard time":    "Europe/Berlin",
	"central european daylight time":    "Europe/Berlin",
	"romance standard time":             "Europe/Paris",
	"romance daylight time":             "Europe/Paris",
	"west europe standard time":         "Europe/Paris",
	"europe standard time":              "Europe/Berlin",
	"eastern europe standard time":      "Europe/Bucharest",
	"eastern europe daylight time":      "Europe/Bucharest",
	"russia standard time":              "Europe/Moscow",
	"russian standard time":             "Europe/Moscow",
	"turkey standard time":              "Europe/Istanbul",
	"africa standard time":              "Africa/Johannesburg",
	"west central africa standard time": "Africa/Lagos",
	"east africa standard time":         "Africa/Nairobi",
	"egypt standard time":               "Africa/Cairo",
	"south africa standard time":        "Africa/Johannesburg",

	// Asia and the Pacific
	"tokyo standard time":             "Asia/Tokyo",
	"korea standard time":             "Asia/Seoul",
	"seoul standard time":             "Asia/Seoul",
	"singapore standard time":         "Asia/Singapore",
	"china standard time":             "Asia/Shanghai",
	"taipei standard time":            "Asia/Taipei",
	"hong kong standard time":         "Asia/Hong_Kong",
	"india standard time":             "Asia/Kolkata",
	"indian standard time":            "Asia/Kolkata",
	"pakistan standard time":          "Asia/Karachi",
	"bangladesh standard time":        "Asia/Dhaka",
	"sri lanka standard time":         "Asia/Colombo",
	"nepal standard time":             "Asia/Kathmandu",
	"myanmar standard time":           "Asia/Yangon",
	"thailand standard time":          "Asia/Bangkok",
	"vietnam standard time":           "Asia/Ho_Chi_Minh",
	"indochina time":                  "Asia/Ho_Chi_Minh",
	"jakarta standard time":           "Asia/Jakarta",
	"central indonesia standard time": "Asia/Makassar",
	"eastern indonesia standard time": "Asia/Jayapura",
	"philippine standard time":        "Asia/Manila",
	"malaysia standard time":          "Asia/Kuala_Lumpur",
	"arabian standard time":           "Asia/Riyadh",
	"arabic standard time":            "Asia/Baghdad",
	"iran standard time":              "Asia/Tehran",
	"iran daylight time":              "Asia/Tehran",
	"israel standard time":            "Asia/Jerusalem",
	"israel daylight time":            "Asia/Jerusalem",
	"jordan standard time":            "Asia/Amman",
	"gulf standard time":              "Asia/Dubai",
	"arabian daylight time":           "Asia/Dubai",

	// Oceania
	"australia eastern standard time": "Australia/Sydney",
	"aus eastern standard time":       "Australia/Sydney",
	"australia eastern daylight time": "Australia/Sydney",
	"australia central standard time": "Australia/Adelaide",
	"aus central standard time":       "Australia/Adelaide",
	"australia central daylight time": "Australia/Adelaide",
	"australia western standard time": "Australia/Perth",
	"aus western standard time":       "Australia/Perth",
	"australia western daylight time": "Australia/Perth",
	"new zealand standard time":       "Pacific/Auckland",
	"new zealand daylight time":       "Pacific/Auckland",
	"fiji standard time":              "Pacific/Fiji",
	"hawaii standard time":            "Pacific/Honolulu",
	"marquesas standard time":         "Pacific/Marquesas",
	"samoa standard time":             "Pacific/Apia",
}

// WindowsTimezoneToIANA maps a Windows timezone ID to an IANA zone. Inputs
// already in IANA form are accepted when Go can load them.
func WindowsTimezoneToIANA(id string) (string, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", false
	}
	if mapped, ok := windowsToIANATimezones[strings.ToLower(id)]; ok {
		return mapped, true
	}
	if _, err := time.LoadLocation(id); err == nil {
		return id, true
	}
	return "", false
}

// NormalizeTimezone validates and canonicalizes a timezone. Windows IDs are
// mapped first, then the resulting IANA name is checked against the embedded
// timezone database.
func NormalizeTimezone(tz string) (string, error) {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		return "", fmt.Errorf("%w: 时区不能为空", ErrInvalid)
	}
	if mapped, ok := WindowsTimezoneToIANA(tz); ok {
		tz = mapped
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return "", fmt.Errorf("%w: 时区「%s」不存在: %v", ErrInvalid, tz, err)
	}
	return tz, nil
}
