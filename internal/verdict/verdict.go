// Package verdict holds the outcome type shared by every rule-based audit (Linux hosts over SSH, databases, network
// device configs). It is separate so an audit of one kind does not have to import another.
package verdict

// Status of a hardening rule on one target.
type Status string

const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Unknown Status = "unknown" // the facts needed were not collected (reason says why)
)

// Result is a rule's verdict with the evidence that justifies it.
type Result struct {
	Status      Status
	Evidence    string
	Reason      string // for Unknown
	Remediation string
}
