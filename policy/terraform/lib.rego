# Shared helpers for policies evaluated against `terraform show -json <plan>`.
package terraform.lib

# Resources that will exist after apply (create/update/no-op, not delete).
resources contains r if {
	some r in input.resource_changes
	r.mode == "managed"
	not "delete" in r.change.actions
	r.change.after != null
}

resources_of(t) := {r | some r in resources; r.type == t}

# Root-module configuration blocks (expressions + references).
config_resources contains c if {
	some c in input.configuration.root_module.resources
}
