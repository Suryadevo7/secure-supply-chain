# POLICY 3 — No SSH (tcp/22) open to 0.0.0.0/0 or ::/0.
#
# Covers inline security-group ingress blocks, aws_security_group_rule and
# aws_vpc_security_group_ingress_rule, including "all protocols" (-1) rules
# and port ranges that contain 22.
package terraform.network

import data.terraform.lib

world_v4 := "0.0.0.0/0"

world_v6 := "::/0"

all_protocols := {"-1", "all"}

tcp := {"tcp", "6"}

covers_22(proto, _, _) if lower(sprintf("%v", [proto])) in all_protocols

covers_22(proto, from, to) if {
	lower(sprintf("%v", [proto])) in tcp
	from <= 22
	to >= 22
}

open_to_world(rule) if world_v4 in object.get(rule, "cidr_blocks", [])

open_to_world(rule) if world_v6 in object.get(rule, "ipv6_cidr_blocks", [])

deny contains msg if {
	some r in lib.resources_of("aws_security_group")
	some rule in r.change.after.ingress
	covers_22(rule.protocol, rule.from_port, rule.to_port)
	open_to_world(rule)
	msg := sprintf("NET-001 %s: ingress allows SSH (22) from the internet", [r.address])
}

deny contains msg if {
	some r in lib.resources_of("aws_security_group_rule")
	r.change.after.type == "ingress"
	covers_22(r.change.after.protocol, r.change.after.from_port, r.change.after.to_port)
	open_to_world(r.change.after)
	msg := sprintf("NET-001 %s: ingress allows SSH (22) from the internet", [r.address])
}

deny contains msg if {
	some r in lib.resources_of("aws_vpc_security_group_ingress_rule")
	a := r.change.after
	vpc_rule_world(a)
	vpc_rule_covers_22(a)
	msg := sprintf("NET-001 %s: ingress allows SSH (22) from the internet", [r.address])
}

vpc_rule_world(a) if a.cidr_ipv4 == world_v4

vpc_rule_world(a) if a.cidr_ipv6 == world_v6

vpc_rule_covers_22(a) if lower(a.ip_protocol) in all_protocols

vpc_rule_covers_22(a) if covers_22(a.ip_protocol, a.from_port, a.to_port)
