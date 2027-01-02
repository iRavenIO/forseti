// Package domain holds what the parts of Forseti tell each other, and the errors that only Forseti answers.
package domain

import "github.com/iRavenIO/odin/pkg/errs"

func init() {
	errs.Register("kind_unknown", 404, "There is no such kind of policy.")
	errs.Register("scope_unknown", 404, "There is no such scope.")
	errs.Register("document_unknown", 404, "There is no such document, or it has no such version.")
	errs.Register("policy_invalid", 422, "The policy has a fault. Nothing was saved.")
	errs.Register("id_taken", 409, "Another scope has a document with this id.")
	errs.Register("version_not_higher", 409, "The version in the document must be above every version before it.")
	errs.Register("version_jump", 409, "The version is far above every version before it. Those numbers can never be used again. Confirm it if it is meant.")
	errs.Register("version_required", 428, "The header If-Match must name the version that was read, or If-None-Match must be * for the first save.")
	errs.Register("policy_not_ready", 503, "Forseti is not ready yet. This does not mean that there is no policy.")
	errs.Register("credential_stale", 412, "The groups of this user changed. Renew the credential, then ask again.")
	errs.Register("policy_behind", 503, "The database holds less than what was published. It came back from a backup, and an owner has to start a new epoch.")
	errs.Register("policy_conflict", 409, "Two policies cannot hold together. One of the two documents has to change.")
	errs.Register("documents_busy", 503, "Other documents were saved again and again while this one was checked. Nothing was saved. Send it again.")
	errs.Register("old_key_closed", 409, "The old signing key does not open, and a planned change needs it. When the key service was only away, try again. When the key is lost, use the reason lost.")
	errs.Register("epoch_too_high", 409, "The published record names an epoch that is too high to be true. Delete the record forseti:live:run from the cache if it is false, or name its epoch in epoch_above.")
	errs.Register("document_too_large", 413, "The document is larger than the installation allows.")
}

// Run is the kind of the policies for the work of agents.
const Run = "run"

// Installation is the scope of the document that holds for everybody. Every other scope is the id of a group.
const Installation = "installation"

// Fault is one thing that is wrong in a document, or a warning. Line is 0 when it stands on no line.
type Fault struct {
	Key    string `json:"key"`
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Version is one version of the document of a kind and a scope. ID and Version stand inside Bytes.
type Version struct {
	Kind, Scope, ID, SHA384, Actor string
	Version, Size, At              int64
	Warnings                       []Fault
	Bytes                          []byte
	// Gone says that the group of the scope was removed. Only a live version has it.
	Gone bool
	// Overridden says that the owner saved it although it stopped somebody, and SetsHit in how many sets of groups.
	Overridden bool
	SetsHit    int64
}

// What is to be told of an alert.
const (
	Raise = "raise"
	Clear = "clear"
)

// Alert is one that the queue has still to be told of. Step is Raise or Clear, and Data is an object of JSON.
type Alert struct {
	Key, About, Data, Step string
	AskedAt                int64
}

// Layer is a live document as a person's answer has it. When is the condition of a block, and nil for the base of a scope.
type Layer struct {
	Scope, ID, SHA384 string
	Version           int64
	Bytes, When       []byte
	// Actor saved it last.
	Actor string
	// Gone says that the group of the scope was removed. The document still holds for whoever is in the group.
	Gone bool
}
