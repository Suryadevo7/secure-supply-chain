package terraform.rds_test

import data.terraform.rds

db(t, after) := {"resource_changes": [{
	"address": sprintf("%s.t", [t]), "mode": "managed", "type": t, "name": "t",
	"change": {"actions": ["create"], "after": after},
}]}

test_encrypted_instance_allowed if {
	count(rds.deny) == 0 with input as db("aws_db_instance", {"storage_encrypted": true, "publicly_accessible": false})
}

test_unencrypted_instance_denied if {
	count(rds.deny) == 1 with input as db("aws_db_instance", {"storage_encrypted": false})
}

test_missing_flag_denied if {
	count(rds.deny) == 1 with input as db("aws_rds_cluster", {"engine": "aurora-postgresql"})
}

test_replica_inherits_encryption if {
	count(rds.deny) == 0 with input as db("aws_db_instance", {"replicate_source_db": "src"})
}

test_public_instance_denied if {
	count(rds.deny) == 1 with input as db("aws_db_instance", {"storage_encrypted": true, "publicly_accessible": true})
}

test_deleted_resource_ignored if {
	inp := {"resource_changes": [{
		"address": "aws_db_instance.old", "mode": "managed", "type": "aws_db_instance", "name": "old",
		"change": {"actions": ["delete"], "after": null},
	}]}
	count(rds.deny) == 0 with input as inp
}

# Regression: terraform plan JSON renders unset attributes as null.
test_null_replica_field_still_evaluated if {
	count(rds.deny) == 1 with input as db("aws_db_instance", {"storage_encrypted": false, "replicate_source_db": null})
}

test_empty_replica_field_still_evaluated if {
	count(rds.deny) == 1 with input as db("aws_db_instance", {"storage_encrypted": false, "replicate_source_db": ""})
}
