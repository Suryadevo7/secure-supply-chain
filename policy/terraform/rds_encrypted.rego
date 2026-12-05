# POLICY 2 — RDS storage must be encrypted at rest.
package terraform.rds

import data.terraform.lib

encrypted_types := {"aws_db_instance", "aws_rds_cluster"}

deny contains msg if {
	some t in encrypted_types
	some r in lib.resources_of(t)
	not is_replica(r.change.after) # read replicas inherit the source's encryption
	r.change.after.storage_encrypted != true
	msg := sprintf("RDS-001 %s: storage_encrypted must be true", [r.address])
}

# Missing attribute counts as unencrypted (default is false).
deny contains msg if {
	some t in encrypted_types
	some r in lib.resources_of(t)
	not is_replica(r.change.after)
	not has_key(r.change.after, "storage_encrypted")
	msg := sprintf("RDS-001 %s: storage_encrypted must be true", [r.address])
}

deny contains msg if {
	some r in lib.resources_of("aws_db_instance")
	r.change.after.publicly_accessible == true
	msg := sprintf("RDS-002 %s: publicly_accessible must be false", [r.address])
}

has_key(obj, k) if _ = obj[k]

# Terraform renders an unset replicate_source_db as null. `not null` is false in
# Rego, so test for a real, non-empty value instead of truthiness.
is_replica(after) if {
	src := after.replicate_source_db
	is_string(src)
	src != ""
}
