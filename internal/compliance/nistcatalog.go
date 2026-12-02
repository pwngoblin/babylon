package compliance

// nistBaseControls lists the active (not withdrawn) base control identifiers of NIST SP 800-53 Rev. 5, 300 of them
// across 20 families. Identifiers only; no standard text. Generated from NIST's published OSCAL catalogue, release 5.2.0:
//
//	github.com/usnistgov/oscal-content, commit 5006f18c8047643eaa70e35dd0d20a58bcc41856,
//	nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json
//
// Enhancements (AC-2(1) and similar, 850 of them) are not counted: coverage is stated against base controls.
var nistBaseControls = []string{
	"AC-1", "AC-2", "AC-3", "AC-4", "AC-5", "AC-6", "AC-7", "AC-8", "AC-9", "AC-10", "AC-11", "AC-12", "AC-14",
	"AC-16", "AC-17", "AC-18", "AC-19", "AC-20", "AC-21", "AC-22", "AC-23", "AC-24", "AC-25", "AT-1", "AT-2",
	"AT-3", "AT-4", "AT-6", "AU-1", "AU-2", "AU-3", "AU-4", "AU-5", "AU-6", "AU-7", "AU-8", "AU-9", "AU-10",
	"AU-11", "AU-12", "AU-13", "AU-14", "AU-16", "CA-1", "CA-2", "CA-3", "CA-5", "CA-6", "CA-7", "CA-8", "CA-9",
	"CM-1", "CM-2", "CM-3", "CM-4", "CM-5", "CM-6", "CM-7", "CM-8", "CM-9", "CM-10", "CM-11", "CM-12", "CM-13",
	"CM-14", "CP-1", "CP-2", "CP-3", "CP-4", "CP-6", "CP-7", "CP-8", "CP-9", "CP-10", "CP-11", "CP-12", "CP-13",
	"IA-1", "IA-2", "IA-3", "IA-4", "IA-5", "IA-6", "IA-7", "IA-8", "IA-9", "IA-10", "IA-11", "IA-12", "IA-13",
	"IR-1", "IR-2", "IR-3", "IR-4", "IR-5", "IR-6", "IR-7", "IR-8", "IR-9", "MA-1", "MA-2", "MA-3", "MA-4",
	"MA-5", "MA-6", "MA-7", "MP-1", "MP-2", "MP-3", "MP-4", "MP-5", "MP-6", "MP-7", "MP-8", "PE-1", "PE-2",
	"PE-3", "PE-4", "PE-5", "PE-6", "PE-8", "PE-9", "PE-10", "PE-11", "PE-12", "PE-13", "PE-14", "PE-15",
	"PE-16", "PE-17", "PE-18", "PE-19", "PE-20", "PE-21", "PE-22", "PE-23", "PL-1", "PL-2", "PL-4", "PL-7",
	"PL-8", "PL-9", "PL-10", "PL-11", "PM-1", "PM-2", "PM-3", "PM-4", "PM-5", "PM-6", "PM-7", "PM-8", "PM-9",
	"PM-10", "PM-11", "PM-12", "PM-13", "PM-14", "PM-15", "PM-16", "PM-17", "PM-18", "PM-19", "PM-20", "PM-21",
	"PM-22", "PM-23", "PM-24", "PM-25", "PM-26", "PM-27", "PM-28", "PM-29", "PM-30", "PM-31", "PM-32", "PS-1",
	"PS-2", "PS-3", "PS-4", "PS-5", "PS-6", "PS-7", "PS-8", "PS-9", "PT-1", "PT-2", "PT-3", "PT-4", "PT-5",
	"PT-6", "PT-7", "PT-8", "RA-1", "RA-2", "RA-3", "RA-5", "RA-6", "RA-7", "RA-8", "RA-9", "RA-10", "SA-1",
	"SA-2", "SA-3", "SA-4", "SA-5", "SA-8", "SA-9", "SA-10", "SA-11", "SA-15", "SA-16", "SA-17", "SA-20",
	"SA-21", "SA-22", "SA-23", "SA-24", "SC-1", "SC-2", "SC-3", "SC-4", "SC-5", "SC-6", "SC-7", "SC-8", "SC-10",
	"SC-11", "SC-12", "SC-13", "SC-15", "SC-16", "SC-17", "SC-18", "SC-20", "SC-21", "SC-22", "SC-23", "SC-24",
	"SC-25", "SC-26", "SC-27", "SC-28", "SC-29", "SC-30", "SC-31", "SC-32", "SC-34", "SC-35", "SC-36", "SC-37",
	"SC-38", "SC-39", "SC-40", "SC-41", "SC-42", "SC-43", "SC-44", "SC-45", "SC-46", "SC-47", "SC-48", "SC-49",
	"SC-50", "SC-51", "SI-1", "SI-2", "SI-3", "SI-4", "SI-5", "SI-6", "SI-7", "SI-8", "SI-10", "SI-11", "SI-12",
	"SI-13", "SI-14", "SI-15", "SI-16", "SI-17", "SI-18", "SI-19", "SI-20", "SI-21", "SI-22", "SI-23", "SR-1",
	"SR-2", "SR-3", "SR-4", "SR-5", "SR-6", "SR-7", "SR-8", "SR-9", "SR-10", "SR-11", "SR-12",
}
