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
// A layer with a condition (When) belongs to the one without, the base of its scope, and can only narrow it. This package
// does not read conditions. A place that cannot judge one merges the layer as if it applied.
//
// The files that are not tests import the standard library and pkg/signed only, so that a program on a device can use the
// package.
package envelope
