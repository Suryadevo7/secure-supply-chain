package terraform.s3_test

import data.terraform.s3

pab := {"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}

rc(t, n, after) := {
	"address": sprintf("%s.%s", [t, n]), "mode": "managed", "type": t, "name": n,
	"change": {"actions": ["create"], "after": after},
}

test_bucket_without_block_denied if {
	count(s3.deny) == 1 with input as {"resource_changes": [rc("aws_s3_bucket", "b", {"bucket": "b"})]}
}

test_account_level_block_protects_all_buckets if {
	inp := {"resource_changes": [
		rc("aws_s3_bucket", "b", {"bucket": "b"}),
		rc("aws_s3_account_public_access_block", "acct", pab),
	]}
	count(s3.deny) == 0 with input as inp
}

test_block_matched_by_reference if {
	inp := {
		"resource_changes": [rc("aws_s3_bucket", "b", {"bucket": null}), rc("aws_s3_bucket_public_access_block", "b", pab)],
		"configuration": {"root_module": {"resources": [{
			"type": "aws_s3_bucket_public_access_block", "name": "b",
			"expressions": {"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}},
		}]}},
	}
	count(s3.deny) == 0 with input as inp
}

test_partial_block_denied if {
	inp := {"resource_changes": [
		rc("aws_s3_bucket", "b", {"bucket": "b"}),
		rc("aws_s3_bucket_public_access_block", "b", object.union(pab, {"bucket": "b", "ignore_public_acls": false})),
	]}
	count(s3.deny) == 1 with input as inp
}

test_public_read_write_acl_denied if {
	inp := {"resource_changes": [
		rc("aws_s3_account_public_access_block", "acct", pab),
		rc("aws_s3_bucket_acl", "b", {"acl": "public-read-write"}),
	]}
	count(s3.deny) == 1 with input as inp
}

test_wildcard_principal_with_condition_allowed if {
	policy := json.marshal({"Statement": [{
		"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*",
		"Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123"}},
	}]})
	inp := {"resource_changes": [
		rc("aws_s3_account_public_access_block", "acct", pab),
		rc("aws_s3_bucket_policy", "b", {"policy": policy}),
	]}
	count(s3.deny) == 0 with input as inp
}

test_wildcard_principal_list_denied if {
	policy := json.marshal({"Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "s3:*", "Resource": "*"}]})
	inp := {"resource_changes": [
		rc("aws_s3_account_public_access_block", "acct", pab),
		rc("aws_s3_bucket_policy", "b", {"policy": policy}),
	]}
	count(s3.deny) == 1 with input as inp
}

test_unknown_policy_not_evaluated if {
	inp := {"resource_changes": [
		rc("aws_s3_account_public_access_block", "acct", pab),
		rc("aws_s3_bucket_policy", "b", {"policy": null}),
	]}
	count(s3.deny) == 0 with input as inp
}
