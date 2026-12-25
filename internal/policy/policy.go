// Package policy parses and validates an augur.policy/v0 document.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Hedronite/augur/internal/model"
)

// Document constants and defaults (SPEC §4).
const (
	schemaID             = "augur.policy/v0"
	defaultHostLabel     = "host"
	defaultReplicaLabel  = "replica"
	defaultRedHold       = 10 * time.Minute
	defaultDeadmanWindow = 5 * time.Minute
	redHoldKeyword       = "node_exporter_red_hold"
	// maxValueBytes bounds every excerpt stored in a FieldError. render.Errors
	// truncates again; this only keeps the parser from holding a long string.
	maxValueBytes = 200
	// deferredAfter marks an escalate.after that names node_exporter_red_hold.
	// Resolution waits until the whole document is read, because the key may
	// appear after the rules.
	deferredAfter = time.Duration(-1)
)

var (
	// durationPattern is the grammar the policy schema accepts, on purpose
	// narrower than time.ParseDuration: a whole number and one unit.
	durationPattern = regexp.MustCompile(`^[0-9]+(s|m|h)$`)
	// dateTimePattern is the schema's date-time pattern, character for
	// character: expires_at is accepted exactly when policy.v0.json accepts it,
	// so a change to one text is a change to both.
	dateTimePattern = regexp.MustCompile(
		`^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
	yamlLinePattern = regexp.MustCompile(`line ([0-9]+)`)
)

// coreTags are the only node tags a policy may use. !!timestamp is included
// because the YAML resolver assigns it implicitly to an unquoted RFC3339 value,
// which the shipped policies rely on for expires_at, and its JSON form is a
// string. Everything else, custom tags and explicit !!binary or !!set included,
// is refused: a policy is data an operator reviews, so it may not smuggle a
// value past review with a tag.
var coreTags = map[string]bool{
	"!!str": true, "!!int": true, "!!bool": true, "!!null": true,
	"!!float": true, "!!map": true, "!!seq": true, "!!timestamp": true,
	"tag:yaml.org,2002:str": true, "tag:yaml.org,2002:int": true,
	"tag:yaml.org,2002:bool": true, "tag:yaml.org,2002:null": true,
	"tag:yaml.org,2002:float": true, "tag:yaml.org,2002:map": true,
	"tag:yaml.org,2002:seq": true, "tag:yaml.org,2002:timestamp": true,
}

// strictParse decodes exactly one YAML document and refuses the features a
// policy may not use: a second document, anchors, aliases, merge keys,
// duplicate keys, and any tag outside the core set. The differential harness
// calls it too, so the schema-side check and Parse refuse the same documents;
// JSON Schema cannot see YAML features, and both sides must agree.
//
// A nil node with a nil error means the input is empty.
func strictParse(data []byte) (*yaml.Node, *model.FieldError) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, &model.FieldError{
			Line:    yamlErrorLine(err),
			Value:   excerpt(err.Error()),
			Problem: "the policy is not valid YAML",
			Fix:     "check the indentation and quoting near this line",
		}
	}
	if fe := checkTrailingDoc(dec); fe != nil {
		return nil, fe
	}
	root := unwrapDocument(&doc)
	if root == nil {
		return nil, nil
	}
	if fe := checkYAMLFeatures(root, ""); fe != nil {
		return nil, fe
	}
	return root, nil
}

// checkTrailingDoc refuses anything other than EOF after the first document:
// a second non-empty document or a trailing tail that does not parse.
func checkTrailingDoc(dec *yaml.Decoder) *model.FieldError {
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return &model.FieldError{
			Line:    yamlErrorLine(err),
			Value:   excerpt(err.Error()),
			Problem: "the document after the policy is not valid YAML",
			Fix:     "remove everything after the --- separator",
		}
	case !isEmptyDocument(&extra):
		return &model.FieldError{
			Line:    extra.Content[0].Line,
			Problem: "a second YAML document follows the policy",
			Fix:     "keep one document per file; remove the --- separator and everything after it",
		}
	default:
		return nil
	}
}

func unwrapDocument(doc *yaml.Node) *yaml.Node {
	if doc.Kind != yaml.DocumentNode {
		return doc
	}
	if len(doc.Content) == 0 {
		return nil
	}
	return doc.Content[0]
}

// isEmptyDocument reports a document with no content: a stray --- separator, or
// nothing but comments after one. An explicit null document is content.
func isEmptyDocument(n *yaml.Node) bool {
	if n.Kind == 0 || len(n.Content) == 0 {
		return true
	}
	return len(n.Content) == 1 && n.Content[0].Tag == "!!null" && n.Content[0].Value == ""
}

// checkYAMLFeatures walks the tree and returns the first refused feature.
func checkYAMLFeatures(n *yaml.Node, path string) *model.FieldError {
	if n.Anchor != "" {
		return &model.FieldError{Line: n.Line, Path: path, Value: excerpt(n.Value),
			Problem: "anchors are not allowed in a policy",
			Fix:     "write the value where it is used; an anchor hides it from review"}
	}
	// No separate alias check: an alias can only refer to an anchor defined
	// earlier in the same document, and the walk reaches that anchor first, so
	// refusing the anchor already refuses every alias of it.
	if n.Tag != "" && !coreTags[n.Tag] {
		return &model.FieldError{Line: n.Line, Path: path, Value: excerpt(n.Value),
			Problem: "the tag " + n.Tag + " is not allowed in a policy",
			Fix:     "drop the tag; a policy uses plain values only, and text is quoted"}
	}
	switch n.Kind {
	case yaml.SequenceNode:
		return checkSequenceFeatures(n, path)
	case yaml.MappingNode:
		return checkMappingFeatures(n, path)
	default:
		return nil
	}
}

func checkSequenceFeatures(n *yaml.Node, path string) *model.FieldError {
	for i, item := range n.Content {
		if fe := checkYAMLFeatures(item, fmt.Sprintf("%s[%d]", path, i)); fe != nil {
			return fe
		}
	}
	return nil
}

func checkMappingFeatures(n *yaml.Node, path string) *model.FieldError {
	seen := make(map[string]bool, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		childPath := keyPath(path, k.Value)
		if fe := checkMappingKey(k, childPath, seen); fe != nil {
			return fe
		}
		seen[k.Value] = true
		if fe := checkYAMLFeatures(k, childPath); fe != nil {
			return fe
		}
		if fe := checkYAMLFeatures(n.Content[i+1], childPath); fe != nil {
			return fe
		}
	}
	return nil
}

func checkMappingKey(k *yaml.Node, childPath string, seen map[string]bool) *model.FieldError {
	if k.Tag == "!!merge" || k.Value == "<<" {
		return &model.FieldError{Line: k.Line, Path: childPath, Value: excerpt(k.Value),
			Problem: "merge keys are not allowed in a policy",
			Fix:     "write the merged keys out in full"}
	}
	if seen[k.Value] {
		return &model.FieldError{Line: k.Line, Path: childPath, Value: excerpt(k.Value),
			Problem: "duplicate key",
			Fix:     "keep a single " + k.Value + " entry"}
	}
	return nil
}

// keyPath joins a mapping key onto a field path.
func keyPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

// Parse reads strict YAML (unknown keys are errors) and returns the policy
// with defaults applied and SHA256 set. It collects every problem rather than
// stopping at the first; a non-empty slice means exit 4. The returned policy
// is the zero value whenever the slice is non-empty, so a half-read policy can
// never be used.
func Parse(data []byte) (model.Policy, []model.FieldError) {
	root, fe := strictParse(data)
	if fe != nil {
		return model.Policy{}, []model.FieldError{*fe}
	}
	if root == nil {
		return model.Policy{}, []model.FieldError{{
			Problem: "the policy is empty",
			Fix:     "start with schema: " + schemaID,
		}}
	}
	if root.Kind != yaml.MappingNode {
		return model.Policy{}, []model.FieldError{{
			Line:    root.Line,
			Problem: "the policy must be a mapping of keys to values",
			Value:   excerpt(root.Value),
			Fix:     "write each setting as key: value on its own line",
		}}
	}

	p := model.Policy{
		HostLabel:           defaultHostLabel,
		ReplicaLabel:        defaultReplicaLabel,
		NodeExporterRedHold: defaultRedHold,
		Watchdog:            model.Watchdog{DeadmanWindow: defaultDeadmanWindow},
		SHA256:              sha256Hex(data),
	}
	v := &validator{p: &p}
	v.document(root)
	if len(v.errs) > 0 {
		return model.Policy{}, v.errs
	}
	return p, nil
}

// validator walks the document once, collecting every problem it finds.
type validator struct {
	p    *model.Policy
	errs []model.FieldError
}

// add records one problem at a field path.
func (v *validator) add(n *yaml.Node, path, problem, fix string) {
	line := 0
	if n != nil {
		line = n.Line
	}
	v.errs = append(v.errs, model.FieldError{
		Line:    line,
		Path:    path,
		Value:   scalarText(n),
		Problem: problem,
		Fix:     fix,
	})
}

// topLevelHandlers dispatches each recognized policy key to its field validator.
var topLevelHandlers = map[string]func(*validator, *yaml.Node, string){
	"schema":                 (*validator).schemaVersion,
	"declaration":            (*validator).declaration,
	"default":                (*validator).defaultSeverity,
	"host_label":             (*validator).hostLabel,
	"replica_label":          (*validator).replicaLabel,
	"replicas":               (*validator).replicas,
	"target_labels":          (*validator).targetLabels,
	"watchdog":               (*validator).watchdog,
	"node_exporter_red_hold": (*validator).nodeExporterRedHold,
	"first_class_hosts":      (*validator).firstClassHosts,
	"rules":                  (*validator).rules,
	"holds":                  (*validator).holds,
}

// document validates the top-level mapping.
func (v *validator) document(root *yaml.Node) {
	seen := make(map[string]bool)
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, val := root.Content[i], root.Content[i+1]
		name := key.Value
		if seen[name] {
			v.add(key, name, "duplicate key", "keep a single "+name+" entry")
			continue
		}
		seen[name] = true
		handle, ok := topLevelHandlers[name]
		if !ok {
			v.add(key, name, "unknown key", "remove it, or check the spelling against the policy schema")
			continue
		}
		handle(v, val, name)
	}
	for _, required := range []string{"schema", "default", "watchdog", "rules"} {
		if !seen[required] {
			v.add(root, required, "required", "add a "+required+" entry")
		}
	}
	v.resolveDeferred()
}

func (v *validator) defaultSeverity(val *yaml.Node, name string) {
	if sev, ok := v.severity(val, name); ok {
		v.p.Default = sev
	}
}

func (v *validator) hostLabel(val *yaml.Node, name string) {
	if s, ok := v.nonEmptyString(val, name); ok {
		v.p.HostLabel = s
	}
}

func (v *validator) replicaLabel(val *yaml.Node, name string) {
	if s, ok := v.nonEmptyString(val, name); ok {
		v.p.ReplicaLabel = s
	}
}

func (v *validator) replicas(val *yaml.Node, name string) {
	if list, ok := v.slugList(val, name, true); ok {
		v.p.Replicas = list
	}
}

func (v *validator) nodeExporterRedHold(val *yaml.Node, name string) {
	if d, ok := v.duration(val, name); ok {
		v.p.NodeExporterRedHold = d
	}
}

func (v *validator) firstClassHosts(val *yaml.Node, name string) {
	if list, ok := v.slugList(val, name, false); ok {
		v.p.FirstClassHosts = list
	}
}

// resolveDeferred resolves a keyword escalation after the whole document is
// read, because node_exporter_red_hold may appear after the rules.
func (v *validator) resolveDeferred() {
	for i := range v.p.Rules {
		if e := v.p.Rules[i].Escalate; e != nil && e.After == deferredAfter {
			e.After = v.p.NodeExporterRedHold
		}
	}
}

// schemaVersion checks the document identity.
func (v *validator) schemaVersion(n *yaml.Node, path string) {
	if n.Kind != yaml.ScalarNode {
		v.add(n, path, "must be a string", "write schema: "+schemaID)
		return
	}
	if n.Value != schemaID {
		v.add(n, path, "unsupported policy schema", "use "+schemaID)
	}
}

// declaration accepts a sha256 digest, or null for undeclared.
func (v *validator) declaration(n *yaml.Node, path string) {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" {
		return
	}
	if n.Kind != yaml.ScalarNode || !scalarIsString(n) || !model.DeclarationPattern.MatchString(n.Value) {
		v.add(n, path, "is not a declaration digest",
			"write sha256: followed by 64 lowercase hex digits, or null, or remove the key")
		return
	}
	digest := n.Value
	v.p.Declaration = &digest
}

// scalarIsString reports whether a scalar reaches JSON as a string, which is
// what the policy schema accepts wherever it says type: string. A null, an int,
// a float and a bool reach JSON as null, number or boolean and are refused; a
// timestamp and a binary value reach JSON as strings and are accepted.
func scalarIsString(n *yaml.Node) bool {
	switch n.Tag {
	case "!!str", "!!timestamp", "tag:yaml.org,2002:str", "tag:yaml.org,2002:timestamp":
		return true
	}
	return false
}

// nonEmptyString accepts a scalar with at least one character.
func (v *validator) nonEmptyString(n *yaml.Node, path string) (string, bool) {
	if n.Kind != yaml.ScalarNode || !scalarIsString(n) {
		v.add(n, path, "must be a string", "quote the value, or write it as a bare word")
		return "", false
	}
	if n.Value == "" {
		v.add(n, path, "must not be empty", "name the label this key reads")
		return "", false
	}
	return n.Value, true
}

// severity accepts YELLOW or RED. GREEN is refused everywhere: a policy can
// only raise severity, and the fail-closed default is YELLOW.
func (v *validator) severity(n *yaml.Node, path string) (model.Severity, bool) {
	if n.Kind != yaml.ScalarNode {
		v.add(n, path, "must be YELLOW or RED", "write the severity as a bare word")
		return "", false
	}
	switch n.Value {
	case "YELLOW":
		return model.Yellow, true
	case "RED":
		return model.Red, true
	case "GREEN":
		v.add(n, path, "GREEN is not allowed here", "a policy can only raise severity; use YELLOW or RED")
		return "", false
	default:
		v.add(n, path, "unknown severity", "use YELLOW or RED")
		return "", false
	}
}

var durationUnits = map[byte]time.Duration{
	's': time.Second,
	'm': time.Minute,
	'h': time.Hour,
}

// duration accepts the schema's duration grammar.
func (v *validator) duration(n *yaml.Node, path string) (time.Duration, bool) {
	if n.Kind != yaml.ScalarNode {
		v.add(n, path, "must be a duration", "write a whole number and a unit, for example 90s, 10m or 2h")
		return 0, false
	}
	if !durationPattern.MatchString(n.Value) {
		v.add(n, path, "is not a duration", "write a whole number and a unit, for example 90s, 10m or 2h")
		return 0, false
	}
	return v.parseDurationAmount(n, path)
}

func (v *validator) parseDurationAmount(n *yaml.Node, path string) (time.Duration, bool) {
	unit := n.Value[len(n.Value)-1]
	amount, err := strconv.ParseInt(n.Value[:len(n.Value)-1], 10, 64)
	if err != nil {
		v.add(n, path, "is too large", "use a smaller duration")
		return 0, false
	}
	scale := durationUnits[unit]
	if amount > math.MaxInt64/int64(scale) {
		v.add(n, path, "is too large", "use a smaller duration")
		return 0, false
	}
	return time.Duration(amount) * scale, true
}

// slugList validates a list of replica or host slugs.
func (v *validator) slugList(n *yaml.Node, path string, requiredSome bool) ([]string, bool) {
	if n.Kind != yaml.SequenceNode {
		v.add(n, path, "must be a list", "write it as [slug, slug] or as a block list")
		return nil, false
	}
	if requiredSome && len(n.Content) == 0 {
		v.add(n, path, "must list at least one replica",
			"omit the key for single-view mode, or list the replica slugs that reach this source")
		return nil, false
	}
	out := make([]string, 0, len(n.Content))
	seen := make(map[string]bool, len(n.Content))
	okAll := true
	for i, item := range n.Content {
		itemPath := fmt.Sprintf("%s[%d]", path, i)
		if item.Kind != yaml.ScalarNode || !scalarIsString(item) {
			v.add(item, itemPath, "must be a slug", "write it as a bare word, not a number or an empty value")
			okAll = false
			continue
		}
		if !model.SlugPattern.MatchString(item.Value) {
			v.add(item, itemPath, "is not a slug",
				"use 1-32 lowercase letters, digits or hyphens")
			okAll = false
			continue
		}
		if seen[item.Value] {
			v.add(item, itemPath, "duplicate entry", "list each value once")
			okAll = false
			continue
		}
		seen[item.Value] = true
		out = append(out, item.Value)
	}
	return out, okAll
}

// targetLabels validates the optional target_labels list: at most
// MaxTargetLabels unique Prometheus label names, kept in the order given. A
// list with any problem leaves TargetLabels unset; the policy is discarded
// whenever the validator has an error.
func (v *validator) targetLabels(n *yaml.Node, path string) {
	if n.Kind != yaml.SequenceNode {
		v.add(n, path, "must be a list", "write it as [mountpoint, device] or as a block list")
		return
	}
	if len(n.Content) > model.MaxTargetLabels {
		v.add(n, path, "lists too many labels", "name at most 8 labels; the first non-empty value wins")
		return
	}
	out := make([]string, 0, len(n.Content))
	seen := make(map[string]bool, len(n.Content))
	okAll := true
	for i, item := range n.Content {
		itemPath := fmt.Sprintf("%s[%d]", path, i)
		if !scalarIsString(item) {
			v.add(item, itemPath, "must be a label name", "write it as a bare word")
			okAll = false
			continue
		}
		if !model.TargetLabelPattern.MatchString(item.Value) {
			v.add(item, itemPath, "is not a label name",
				"use 1-64 letters, digits or underscores, starting with a letter or underscore")
			okAll = false
			continue
		}
		if seen[item.Value] {
			v.add(item, itemPath, "duplicate entry", "list each label once")
			okAll = false
			continue
		}
		seen[item.Value] = true
		out = append(out, item.Value)
	}
	if okAll {
		v.p.TargetLabels = out
	}
}

// catalogue walks the keys of a nested mapping and reports unknown ones.
func (v *validator) catalogue(n *yaml.Node, path string, allowed map[string]bool) map[string]*yaml.Node {
	out := make(map[string]*yaml.Node, len(allowed))
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i], n.Content[i+1]
		keyPath := path + "." + key.Value
		if !allowed[key.Value] {
			v.add(key, keyPath, "unknown key", "remove it, or check the spelling against the policy schema")
			continue
		}
		if _, dup := out[key.Value]; dup {
			v.add(key, keyPath, "duplicate key", "keep a single "+key.Value+" entry")
			continue
		}
		out[key.Value] = val
	}
	return out
}

// watchdog validates the heartbeat block.
func (v *validator) watchdog(n *yaml.Node, path string) {
	if n.Kind != yaml.MappingNode {
		v.add(n, path, "must be a mapping", "set alertname (and optionally deadman_window)")
		return
	}
	keys := v.catalogue(n, path, map[string]bool{"alertname": true, "deadman_window": true})
	alertName, ok := keys["alertname"]
	if !ok {
		v.add(n, path+".alertname", "required", "name the heartbeat alert, usually Watchdog")
	} else if s, ok := v.nonEmptyString(alertName, path+".alertname"); ok {
		v.p.Watchdog.AlertName = s
	}
	if window, ok := keys["deadman_window"]; ok {
		if d, ok := v.duration(window, path+".deadman_window"); ok {
			v.p.Watchdog.DeadmanWindow = d
		}
	}
}

// rules validates the rule list. Any error recorded in v.errs discards the
// whole policy in Parse.
func (v *validator) rules(n *yaml.Node, path string) {
	if n.Kind != yaml.SequenceNode {
		v.add(n, path, "must be a list", "write it as a block list, or [] for a default-only policy")
		return
	}
	ids := make(map[string]bool, len(n.Content))
	rules := make([]model.Rule, 0, len(n.Content))
	for i, item := range n.Content {
		rules = append(rules, v.rule(item, fmt.Sprintf("%s[%d]", path, i), ids))
	}
	v.p.Rules = rules
}

// rule validates one rule.
func (v *validator) rule(n *yaml.Node, path string, ids map[string]bool) model.Rule {
	if n.Kind != yaml.MappingNode {
		v.add(n, path, "must be a mapping", "set id, match and severity")
		return model.Rule{}
	}
	keys := v.catalogue(n, path, map[string]bool{
		"id": true, "match": true, "severity": true, "escalate": true,
	})
	return model.Rule{
		ID:       v.requiredUniqueID(n, keys, path, ids, "rule"),
		Match:    v.requiredMatch(n, keys, path, "add the labels this rule matches"),
		Severity: v.requiredSeverity(n, keys, path),
		Escalate: v.optionalEscalate(keys, path),
	}
}

// requiredUniqueID validates a mandatory, unique rule or hold identifier.
func (v *validator) requiredUniqueID(parent *yaml.Node, keys map[string]*yaml.Node, path string, ids map[string]bool, kind string) string {
	idNode, ok := keys["id"]
	if !ok {
		v.add(parent, path+".id", "required", "give the "+kind+" a lowercase id")
		return ""
	}
	id, ok := v.identifier(idNode, path+".id")
	if !ok {
		return ""
	}
	if ids[id] {
		v.add(idNode, path+".id", "duplicate "+kind+" id", "give each "+kind+" its own id")
		return ""
	}
	ids[id] = true
	return id
}

// requiredMatch validates a mandatory label matcher block.
func (v *validator) requiredMatch(parent *yaml.Node, keys map[string]*yaml.Node, path, fix string) model.Match {
	matchNode, ok := keys["match"]
	if !ok {
		v.add(parent, path+".match", "required", fix)
		return nil
	}
	m, _ := v.match(matchNode, path+".match")
	return m
}

func (v *validator) requiredSeverity(parent *yaml.Node, keys map[string]*yaml.Node, path string) model.Severity {
	sevNode, ok := keys["severity"]
	if !ok {
		v.add(parent, path+".severity", "required", "add severity: YELLOW or RED")
		return ""
	}
	sev, _ := v.severity(sevNode, path+".severity")
	return sev
}

func (v *validator) optionalEscalate(keys map[string]*yaml.Node, path string) *model.Escalate {
	escNode, ok := keys["escalate"]
	if !ok {
		return nil
	}
	return v.escalate(escNode, path+".escalate")
}

// escalate validates an escalation block.
func (v *validator) escalate(n *yaml.Node, path string) *model.Escalate {
	if n.Kind != yaml.MappingNode {
		v.add(n, path, "must be a mapping", "set to, after and hosts")
		return nil
	}
	keys := v.catalogue(n, path, map[string]bool{"to": true, "after": true, "hosts": true})
	v.requiredEscalateTo(n, keys, path)
	return &model.Escalate{
		After: v.requiredEscalateAfter(n, keys, path),
		Hosts: v.requiredEscalateHosts(n, keys, path),
	}
}

func (v *validator) requiredEscalateTo(parent *yaml.Node, keys map[string]*yaml.Node, path string) {
	to, ok := keys["to"]
	if !ok {
		v.add(parent, path+".to", "required", "add to: RED")
		return
	}
	if to.Kind != yaml.ScalarNode || to.Value != "RED" {
		v.add(to, path+".to", "an escalation can only go to RED", "use to: RED")
	}
}

func (v *validator) requiredEscalateAfter(parent *yaml.Node, keys map[string]*yaml.Node, path string) time.Duration {
	after, ok := keys["after"]
	if !ok {
		v.add(parent, path+".after", "required", "add the age at which the alert escalates")
		return deferredAfter
	}
	if after.Kind == yaml.ScalarNode && after.Value == redHoldKeyword {
		// Naming the key defers resolution until the whole document is read,
		// because node_exporter_red_hold may appear after the rules.
		return deferredAfter
	}
	d, _ := v.duration(after, path+".after")
	return d
}

func (v *validator) requiredEscalateHosts(parent *yaml.Node, keys map[string]*yaml.Node, path string) model.EscalateHosts {
	hosts, ok := keys["hosts"]
	if !ok {
		v.add(parent, path+".hosts", "required", "use first_class or all")
		return ""
	}
	if hosts.Kind != yaml.ScalarNode || !validEscalateHosts(hosts.Value) {
		v.add(hosts, path+".hosts", "unknown escalation scope", "use first_class or all")
		return ""
	}
	return model.EscalateHosts(hosts.Value)
}

func validEscalateHosts(s string) bool {
	return s == string(model.HostsFirstClass) || s == string(model.HostsAll)
}

// match validates a label matcher set: every entry must match, and an empty
// set matches nothing, so it is refused.
func (v *validator) match(n *yaml.Node, path string) (model.Match, bool) {
	if n.Kind != yaml.MappingNode {
		v.add(n, path, "must be a mapping of labels to values", "write it as {alertname: SomeAlert}")
		return nil, false
	}
	if len(n.Content) == 0 {
		v.add(n, path, "must match at least one label", "add a label, for example alertname")
		return nil, false
	}
	out := make(model.Match, len(n.Content)/2)
	okAll := true
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i], n.Content[i+1]
		if key.Value == "" {
			v.add(key, path, "a matcher needs a label name", "name the label to read")
			okAll = false
			continue
		}
		entryPath := path + "." + key.Value
		matcher, ok := v.matcher(val, entryPath)
		if !ok {
			okAll = false
			continue
		}
		out[key.Value] = matcher
	}
	return out, okAll
}

// matcher accepts label equality or an anchored regular expression.
func (v *validator) matcher(n *yaml.Node, path string) (model.Matcher, bool) {
	if n.Kind == yaml.ScalarNode {
		if !scalarIsString(n) {
			// A null after the key means the matcher has no value; the schema
			// accepts a string or {regex: ...}, and a null is neither.
			v.add(n, path, "must be a string",
				"give the label a value, or write {regex: pattern} to match by pattern")
			return model.Matcher{}, false
		}
		return model.Matcher{Equals: n.Value}, true
	}
	if n.Kind != yaml.MappingNode {
		v.add(n, path, "must be a value or a {regex: ...} mapping", "write the value as a bare word")
		return model.Matcher{}, false
	}
	keys := v.catalogue(n, path, map[string]bool{"regex": true})
	expr, ok := keys["regex"]
	if !ok {
		v.add(n, path+".regex", "required", "write {regex: \u0022pattern\u0022}")
		return model.Matcher{}, false
	}
	if expr.Kind != yaml.ScalarNode || !scalarIsString(expr) || expr.Value == "" {
		v.add(expr, path+".regex", "must be a pattern", "write a non-empty RE2 pattern")
		return model.Matcher{}, false
	}
	return v.compile(expr, path+".regex")
}

// compile anchors and compiles a policy pattern. JSON Schema cannot see this,
// so it is the engine's own check: it is what fixture 79 exercises.
func (v *validator) compile(n *yaml.Node, path string) (model.Matcher, bool) {
	re, err := regexp.Compile("^(?:" + n.Value + ")$")
	if err != nil {
		v.add(n, path, "is not a valid regular expression", "fix the pattern; RE2 syntax: "+excerpt(err.Error()))
		return model.Matcher{}, false
	}
	return model.Matcher{Regex: re}, true
}

// holds validates the hold list. Any error recorded in v.errs discards the
// whole policy in Parse.
func (v *validator) holds(n *yaml.Node, path string) {
	if n.Kind != yaml.SequenceNode {
		v.add(n, path, "must be a list", "write it as a block list")
		return
	}
	ids := make(map[string]bool, len(n.Content))
	holds := make([]model.Hold, 0, len(n.Content))
	for i, item := range n.Content {
		holds = append(holds, v.hold(item, fmt.Sprintf("%s[%d]", path, i), ids))
	}
	v.p.Holds = holds
}

// hold validates one hold.
func (v *validator) hold(n *yaml.Node, path string, ids map[string]bool) model.Hold {
	if n.Kind != yaml.MappingNode {
		v.add(n, path, "must be a mapping", "set id, match and kind")
		return model.Hold{}
	}
	keys := v.catalogue(n, path, map[string]bool{
		"id": true, "match": true, "kind": true, "expires_at": true,
	})
	kind := v.requiredHoldKind(n, keys, path)
	return model.Hold{
		ID:        v.requiredUniqueID(n, keys, path, ids, "hold"),
		Match:     v.requiredMatch(n, keys, path, "add the labels this hold covers"),
		Kind:      kind,
		ExpiresAt: v.holdExpiresAt(n, keys, path, kind),
	}
}

func (v *validator) requiredHoldKind(parent *yaml.Node, keys map[string]*yaml.Node, path string) model.HoldKind {
	kindNode, hasKind := keys["kind"]
	if !hasKind {
		v.add(parent, path+".kind", "required", "use expected_dark, known_hold or announced_dark")
		return ""
	}
	if kindNode.Kind != yaml.ScalarNode || !validHoldKind(kindNode.Value) {
		v.add(kindNode, path+".kind", "unknown hold kind",
			"use expected_dark, known_hold or announced_dark")
		return ""
	}
	return model.HoldKind(kindNode.Value)
}

func validHoldKind(s string) bool {
	return s == string(model.HoldExpectedDark) ||
		s == string(model.HoldKnown) ||
		s == string(model.HoldAnnouncedDark)
}

func (v *validator) holdExpiresAt(parent *yaml.Node, keys map[string]*yaml.Node, path string, kind model.HoldKind) time.Time {
	expiresNode, hasExpires := keys["expires_at"]
	switch {
	case kind == model.HoldAnnouncedDark && !hasExpires:
		v.add(parent, path+".expires_at", "required for an announced dark",
			"add expires_at so the dark clears itself")
		return time.Time{}
	case kind != model.HoldAnnouncedDark && hasExpires:
		v.add(expiresNode, path+".expires_at", "only announced_dark takes expires_at",
			"remove expires_at, or make this hold an announced_dark")
		return time.Time{}
	case hasExpires:
		ts, ok := parseDateTime(expiresNode.Value)
		if expiresNode.Kind != yaml.ScalarNode || !ok {
			v.add(expiresNode, path+".expires_at", "not an RFC3339 time",
				"write the expiry as 2026-01-15T12:00:00Z")
			return time.Time{}
		}
		return ts
	default:
		return time.Time{}
	}
}

// identifier accepts a bounded rule or hold id.
func (v *validator) identifier(n *yaml.Node, path string) (string, bool) {
	if n.Kind != yaml.ScalarNode || !scalarIsString(n) {
		v.add(n, path, "must be a string", "write a lowercase id")
		return "", false
	}
	if !model.IDPattern.MatchString(n.Value) {
		v.add(n, path, "is not a valid id",
			"use 1-64 lowercase letters, digits or hyphens, starting with a letter or digit")
		return "", false
	}
	return n.Value, true
}

// parseDateTime accepts what the schema's date-time format accepts.
func parseDateTime(s string) (time.Time, bool) {
	if !dateTimePattern.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// scalarText is the raw text of a scalar node, bounded.
func scalarText(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return excerpt(n.Value)
}

// excerpt bounds a stored value to maxValueBytes without splitting a rune. The
// bound is on bytes, not runes: a rune count can admit a string several times
// the size, and an input that is not valid UTF-8 converts to more bytes than it
// started with.
func excerpt(s string) string {
	if len(s) <= maxValueBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxValueBytes {
			break
		}
		cut = i
	}
	return s[:cut]
}

// yamlErrorLine pulls the line number out of a yaml.v3 error.
func yamlErrorLine(err error) int {
	if m := yamlLinePattern.FindStringSubmatch(err.Error()); m != nil {
		if n, convErr := strconv.Atoi(m[1]); convErr == nil {
			return n
		}
	}
	return 0
}

// sha256Hex is the lowercase hex digest of the exact policy bytes.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
