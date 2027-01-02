// Package envelope checks the signed answer of Forseti: the policy documents that hold for one person. A place gives the
// checked layers to policy.MergeLayers of github.com/iRavenIO/aviary/go/policy first and as not sent, and a document of
// the person behind them as a sent layer:
//
//	layers := []policy.Layer{{Source: layer.Source, Policy: p}} // each layer of the answer
//	layers = append(layers, policy.Layer{Source: "own file", Policy: own, Sent: true})
//	merged, err := policy.MergeLayers(layers...)
//
// It must not be done otherwise. Of two sent layers with one id the merge keeps the one with the higher version. So a
// person's own empty document with the id of a layer and a huge version would take the layer's forced values away.
//
// Open checks a new answer, Held gives the one that a device took last, and OpenRecord gives the documents of the
// installation for work that no person starts. The signature, the times, the replay and the change of keys are checked by
// github.com/iRavenIO/odin/pkg/signed. This package adds the checks that make sense for policy only. An error always means
// that nothing may be concluded. It never means that there is no policy.
//
// A layer with a condition (When) is a block. It belongs to the layer without one, the base of its scope, and can only
// narrow. Applying gives the layers that take part in the merge. A block is left out only when its condition is false:
// a fact that is missing, or that this place may not give, and every error in the condition make it apply. On a person's
// own device only the fact place is known. So no time and no repository leaves a block out there.
//
// A fact holds for the moment in which a key is used. So a place calls Applying at each question and keeps no facts. It may
// keep a merged policy under MergeKey. Blocks that apply can end in a conflict that the bases alone do not have. That is
// the refusal Conflict, and never a looser answer.
//
// A block may name a set of values. When two of them have no order, such as allowlist and agent-mcp of run.network.mode, a
// run may end with either, also in place of a value for which nobody can say that it was more open.
//
// Forseti is optional in an installation. Enabled asks Odin whether it is there, and a client asks it before it starts work
// that needs a policy:
//
//	What the place sees                            State          What the place does
//	Odin answers false                             StateOff       Its own documents hold alone, as before Forseti
//	Odin answers true                              StateOn        It needs an answer of Forseti, by the rules above
//	Odin cannot be reached, answers an error, or
//	something that cannot be read                  StateUnknown   It starts no new work that needs a policy
//	Odin answers true, and Forseti answers an
//	error or nothing                               StateOn        As with any missing answer: the held one, else no new work
//
// An error of Forseti's own address never means that it is off.
//
// Settings of the package fold beside this one does what the first paragraph says, folds the result with the settings of a
// run, and checks it.
//
// The files that are not tests import the standard library and pkg/signed only, so that a program on a device can use the
// package.
package envelope
