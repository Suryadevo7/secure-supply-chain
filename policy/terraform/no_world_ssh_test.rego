package terraform.network_test

import data.terraform.network

sg(ingress) := {"resource_changes": [{
	"address": "aws_security_group.t", "mode": "managed", "type": "aws_security_group", "name": "t",
	"change": {"actions": ["create"], "after": {"ingress": [ingress]}},
}]}

vpc_rule(after) := {"resource_changes": [{
	"address": "aws_vpc_security_group_ingress_rule.t", "mode": "managed",
	"type": "aws_vpc_security_group_ingress_rule", "name": "t",
	"change": {"actions": ["create"], "after": after},
}]}

test_ssh_from_world_denied if {
	count(network.deny) == 1 with input as sg({"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]})
}

test_range_containing_22_denied if {
	count(network.deny) == 1 with input as sg({"protocol": "tcp", "from_port": 20, "to_port": 30, "cidr_blocks": ["0.0.0.0/0"]})
}

test_range_not_containing_22_allowed if {
	count(network.deny) == 0 with input as sg({"protocol": "tcp", "from_port": 23, "to_port": 25, "cidr_blocks": ["0.0.0.0/0"]})
}

test_udp_22_allowed if {
	count(network.deny) == 0 with input as sg({"protocol": "udp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]})
}

test_all_protocols_from_world_denied if {
	count(network.deny) == 1 with input as sg({"protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]})
}

test_ipv6_world_denied if {
	count(network.deny) == 1 with input as sg({"protocol": "tcp", "from_port": 22, "to_port": 22, "ipv6_cidr_blocks": ["::/0"]})
}

test_private_cidr_allowed if {
	count(network.deny) == 0 with input as sg({"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]})
}

test_vpc_rule_ssh_denied if {
	count(network.deny) == 1 with input as vpc_rule({"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"})
}

test_vpc_rule_https_allowed if {
	count(network.deny) == 0 with input as vpc_rule({"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "0.0.0.0/0"})
}
