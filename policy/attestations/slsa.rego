# Deploy-time check on a cosign-VERIFIED SLSA v1 provenance statement.
# cosign proves who signed it (keyless identity); this policy proves WHAT was
# claimed: built from this repo, by the release workflow, on main, for exactly
# the digest being deployed.
#
# input: in-toto Statement (decoded DSSE payload)
# data.expected: {repository, workflow_path, ref, digest}
package attestation.slsa

expected := data.expected

deny contains "predicateType must be https://slsa.dev/provenance/v1" if {
	input.predicateType != "https://slsa.dev/provenance/v1"
}

deny contains msg if {
	input.predicate.buildDefinition.buildType != "https://actions.github.io/buildtypes/workflow/v1"
	msg := sprintf("unexpected buildType %v", [input.predicate.buildDefinition.buildType])
}

deny contains msg if {
	wf := input.predicate.buildDefinition.externalParameters.workflow
	wf.repository != expected.repository
	msg := sprintf("built from %v, expected %v", [wf.repository, expected.repository])
}

deny contains msg if {
	wf := input.predicate.buildDefinition.externalParameters.workflow
	wf.path != expected.workflow_path
	msg := sprintf("built by workflow %v, expected %v", [wf.path, expected.workflow_path])
}

deny contains msg if {
	wf := input.predicate.buildDefinition.externalParameters.workflow
	wf.ref != expected.ref
	msg := sprintf("built from ref %v, expected %v", [wf.ref, expected.ref])
}

deny contains "provenance has no source commit" if {
	not source_commit
}

source_commit := c if {
	some dep in input.predicate.buildDefinition.resolvedDependencies
	startswith(dep.uri, "git+")
	c := dep.digest.gitCommit
	regex.match(`^[0-9a-f]{40}$`, c)
}

deny contains msg if {
	not subject_matches
	msg := sprintf("no subject with digest sha256:%v", [expected.digest])
}

subject_matches if {
	some s in input.subject
	s.digest.sha256 == expected.digest
}

deny contains msg if {
	input.predicate.buildDefinition.internalParameters.github.event_name in {"pull_request", "pull_request_target"}
	msg := "image built from a pull_request event must not be deployed"
}
