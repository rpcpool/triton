# The KBS resource policy: a guest reads the registry credential of its owner, each resource that its
# init-data lists in `triton.resources`, and its own secrets. It checks signed SNP claims and
# AS-checked init-data, never the EAR status. The KBS adds `data.approved` and `data.holder`.
# triton-kbs-keyd appends `chips`, `min_tcb` and `measurements` from kbs/trustee and triton-attest.
package policy

import rego.v1

default allow := false

cpu := input.submods.cpu0

snp := cpu.ear_attester_claims.claims

# The AS adds the parsed init-data only after it checks its digest against HOST_DATA.
owner := cpu.ear_verifier_claims.init_data["triton.owner"]

# `<type>/<tag>` names with a comma between them, and `secret/<prefix>*` for each secret with that
# prefix. Without this string no name is listed.
resources := cpu.ear_verifier_claims.init_data["triton.resources"]

path := data["resource-path"]

allow if {
	data.plugin == "resource"
	cpu.ear_attester_claims.tee == "snp"
	platform_ok
	owner_ok
	path_ok
}

# A listed chip at its generation's floor now and at launch, a listed Kata launch at the floor of
# the init-data, no debug and no migration agent.
platform_ok if {
	floor := min_tcb[row]
	tcb_ok(floor, snp.reported_tcb_bootloader, snp.reported_tcb_tee, snp.reported_tcb_snp, snp.reported_tcb_microcode)
	tcb_ok(floor, snp.launch_tcb_bootloader, snp.launch_tcb_tee, snp.launch_tcb_snp, snp.launch_tcb_microcode)
	measurements[snp.measurement] >= min_kata
	snp.policy_debug_allowed == false
	snp.policy_migrate_ma == false
}

# The oldest Kata version that the init-data accepts, as three numbers. `measurements` gives the
# version of a launch in the same form. Without this string the guest gets nothing.
min_kata := [to_number(n) | some n in split(text, ".")] if {
	text := cpu.ear_verifier_claims.init_data["triton.min-kata"]
	is_string(text)
	regex.match(`^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}$`, text)
}

# The row of a chip in `min_tcb`. Zen 4c chips count as Genoa, with microcode numbers of their own.
row := "zen4c" if {
	chips[snp.chip_id] == "genoa"
	snp.cpuid_fam_id == 25
	snp.cpuid_mod_id >= 160
	snp.cpuid_mod_id <= 175
} else := chips[snp.chip_id]

# Four numbers at the floor. A string or an absent claim fails.
tcb_ok(floor, bootloader, tee, svn, microcode) if {
	is_number(bootloader)
	is_number(tee)
	is_number(svn)
	is_number(microcode)
	bootloader >= floor.bootloader
	tee >= floor.tee
	svn >= floor.snp
	microcode >= floor.microcode
}

owner_ok if {
	is_string(owner)
	regex.match(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, owner)
}

listed(type, tag) if {
	is_string(resources)
	some entry in split(resources, ",")
	covers(entry, concat("/", [type, tag]))
}

covers(entry, name) if entry == name

# The requested name has no `*`, so an entry with another `*` covers nothing.
covers(entry, name) if {
	endswith(entry, "*")
	prefix := trim_suffix(entry, "*")
	startswith(prefix, "secret/")
	prefix != "secret/"
	startswith(name, prefix)
}

# The owner's own resources that the init-data lists: `<owner>/<type>/<tag>`.
path_ok if {
	count(path) == 3
	path[0] == owner
	is_string(path[1])
	is_string(path[2])
	regex.match(`^[a-z0-9][a-z0-9._-]{0,62}$`, path[1])
	regex.match(`^[a-z0-9][a-z0-9._-]{0,62}$`, path[2])
	listed(path[1], path[2])
}

# The registry credential that the operator stores for the owner, and no other operator name.
path_ok if {
	count(path) == 3
	path[0] == "triton-op"
	path[1] == owner
	path[2] == "registry-auth"
}

init := cpu.ear_verifier_claims.init_data

# HOST_DATA from the signed report: the SHA-256 of the init-data.
host_data := cpu.ear_attester_claims.init_data if {
	is_string(cpu.ear_attester_claims.init_data)
	regex.match(`^[0-9a-f]{64}$`, cpu.ear_attester_claims.init_data)
}

# The space of the machine's own secrets. A first version names none, and its hash gives it.
space := substring(host_data, 0, 48) if not "triton.space" in object.keys(init)

space := init["triton.space"] if {
	is_string(init["triton.space"])
	regex.match(`^[0-9a-f]{48}$`, init["triton.space"])
}

# A protected secret or image key: the init-data lists it, and its key group approved the machine.
path_ok if {
	count(path) == 3
	path[0] == owner
	regex.match(`^_(secret|image-key)\.[0-9a-f]{48}$`, path[1])
	regex.match(`^[a-z0-9][a-z0-9._-]{0,62}$`, path[2])
	listed(path[1], path[2])
	data.approved == true
}

# The own secrets of the machine, while it holds their space.
path_ok if {
	count(path) == 3
	path[0] == owner
	path[1] == concat(".", ["_machine", space])
	regex.match(`^[a-z0-9][a-z0-9._-]{0,62}$`, path[2])
	data.holder == true
}

# A short-lived write key for one of them, through the guest's encrypted channel.
path_ok if {
	count(path) == 5
	path[0] == "triton-guest"
	path[1] == host_data
	path[2] == space
	path[3] == owner
	regex.match(`^[a-z0-9][a-z0-9._-]{0,62}$`, path[4])
	data.holder == true
}
