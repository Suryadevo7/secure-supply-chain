# POLICY 1 — No public S3 buckets.
#
# Every bucket must be covered by a public access block with all four flags
# on (bucket-level, or account-level), and no ACL or bucket policy may grant
# access to everyone.
package terraform.s3

import data.terraform.lib

public_acls := {"public-read", "public-read-write", "authenticated-read"}

pab_flags := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

deny contains msg if {
	some r in lib.resources_of("aws_s3_bucket_acl")
	r.change.after.acl in public_acls
	msg := sprintf("S3-001 %s: canned ACL %q makes the bucket public", [r.address, r.change.after.acl])
}

deny contains msg if {
	some r in lib.resources_of("aws_s3_bucket")
	r.change.after.acl in public_acls
	msg := sprintf("S3-001 %s: canned ACL %q makes the bucket public", [r.address, r.change.after.acl])
}

deny contains msg if {
	some r in lib.resources_of("aws_s3_bucket_public_access_block")
	some flag in pab_flags
	r.change.after[flag] != true
	msg := sprintf("S3-002 %s: %s must be true", [r.address, flag])
}

deny contains msg if {
	some r in lib.resources_of("aws_s3_account_public_access_block")
	some flag in pab_flags
	r.change.after[flag] != true
	msg := sprintf("S3-002 %s: %s must be true", [r.address, flag])
}

# A bucket is protected if an account-level block exists, or a bucket-level
# block references it (by Terraform reference or by literal bucket name).
account_block_present if count(lib.resources_of("aws_s3_account_public_access_block")) > 0

protected(bucket) if account_block_present

protected(bucket) if {
	some c in lib.config_resources
	c.type == "aws_s3_bucket_public_access_block"
	sprintf("%s.%s", [bucket.type, bucket.name]) in c.expressions.bucket.references
}

protected(bucket) if {
	some pab in lib.resources_of("aws_s3_bucket_public_access_block")
	pab.change.after.bucket == bucket.change.after.bucket
}

deny contains msg if {
	some b in lib.resources_of("aws_s3_bucket")
	not protected(b)
	msg := sprintf("S3-003 %s: no aws_s3_bucket_public_access_block covers this bucket", [b.address])
}

# Bucket policies that allow Principal "*" without any Condition.
deny contains msg if {
	some r in lib.resources_of("aws_s3_bucket_policy")
	is_string(r.change.after.policy)
	doc := json.unmarshal(r.change.after.policy)
	some stmt in as_array(doc.Statement)
	stmt.Effect == "Allow"
	everyone(stmt.Principal)
	not stmt.Condition
	msg := sprintf("S3-004 %s: bucket policy allows Principal \"*\" without a Condition", [r.address])
}

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

everyone("*")

everyone(p) if p.AWS == "*"

everyone(p) if "*" in p.AWS
