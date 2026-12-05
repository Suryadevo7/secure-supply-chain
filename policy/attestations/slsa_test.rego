package attestation.slsa_test

import data.attestation.slsa

exp := {
	"repository": "https://github.com/acme/secure-supply-chain",
	"workflow_path": ".github/workflows/release.yml",
	"ref": "refs/heads/main",
	"digest": "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
}

good := {
	"_type": "https://in-toto.io/Statement/v1",
	"predicateType": "https://slsa.dev/provenance/v1",
	"subject": [{"name": "ghcr.io/acme/payments-ledger", "digest": {"sha256": exp.digest}}],
	"predicate": {"buildDefinition": {
		"buildType": "https://actions.github.io/buildtypes/workflow/v1",
		"externalParameters": {"workflow": {
			"repository": exp.repository,
			"path": exp.workflow_path,
			"ref": "refs/heads/main",
		}},
		"internalParameters": {"github": {"event_name": "push"}},
		"resolvedDependencies": [{
			"uri": "git+https://github.com/acme/secure-supply-chain@refs/heads/main",
			"digest": {"gitCommit": "0123456789abcdef0123456789abcdef01234567"},
		}],
	}},
}

test_good_provenance_allowed if {
	count(slsa.deny) == 0 with input as good with data.expected as exp
}

test_fork_repository_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/predicate/buildDefinition/externalParameters/workflow/repository", "value": "https://github.com/evil/secure-supply-chain"}])
	count(slsa.deny) == 1 with input as bad with data.expected as exp
}

test_feature_branch_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/predicate/buildDefinition/externalParameters/workflow/ref", "value": "refs/heads/feature"}])
	count(slsa.deny) == 1 with input as bad with data.expected as exp
}

test_other_workflow_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/predicate/buildDefinition/externalParameters/workflow/path", "value": ".github/workflows/ci.yml"}])
	count(slsa.deny) == 1 with input as bad with data.expected as exp
}

test_digest_mismatch_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/subject/0/digest/sha256", "value": "ff"}])
	count(slsa.deny) == 1 with input as bad with data.expected as exp
}

test_missing_commit_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/predicate/buildDefinition/resolvedDependencies", "value": []}])
	count(slsa.deny) == 1 with input as bad with data.expected as exp
}

test_pull_request_build_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/predicate/buildDefinition/internalParameters/github/event_name", "value": "pull_request"}])
	count(slsa.deny) == 1 with input as bad with data.expected as exp
}

test_wrong_predicate_type_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/predicateType", "value": "https://slsa.dev/provenance/v0.2"}])
	count(slsa.deny) == 1 with input as bad with data.expected as exp
}
