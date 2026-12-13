# The KBS resource policy: a guest reads `<owner>/<type>/<tag>` and `triton-op/<owner>/registry-auth`
# only for the owner in its init-data.
# It checks signed SNP claims and AS-checked init-data directly, never the EAR status.
# triton-kbs-keyd appends `chips`, `min_tcb` and `measurements` from kbs/trustee and triton-attest.
package policy

import rego.v1

default allow := false

cpu := input.submods.cpu0

snp := cpu.ear_attester_claims.claims

# The AS adds the parsed init-data only after it checks its digest against HOST_DATA.
owner := cpu.ear_verifier_claims.init_data["triton.owner"]

path := data["resource-path"]

allow if {
	data.plugin == "resource"
	cpu.ear_attester_claims.tee == "snp"
	platform_ok
	owner_ok
	path_ok
}

# A listed chip at its generation's floor, a listed Kata launch, no debug and no migration agent.
platform_ok if {
	floor := min_tcb[chips[snp.chip_id]]
	snp.reported_tcb_bootloader >= floor.bootloader
	snp.reported_tcb_tee >= floor.tee
	snp.reported_tcb_snp >= floor.snp
	snp.reported_tcb_microcode >= floor.microcode
	snp.measurement in measurements
	snp.policy_debug_allowed == false
	snp.policy_migrate_ma == false
}

owner_ok if {
	is_string(owner)
	regex.match(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, owner)
}

# The owner's own resources: `<owner>/<type>/<tag>`.
path_ok if {
	count(path) == 3
	path[0] == owner
	is_string(path[1])
	is_string(path[2])
	regex.match(`^[a-z0-9][a-z0-9._-]{0,62}$`, path[1])
	regex.match(`^[a-z0-9][a-z0-9._-]{0,62}$`, path[2])
}

# The registry credential that the operator stores for the owner, and no other operator name.
path_ok if {
	count(path) == 3
	path[0] == "triton-op"
	path[1] == owner
	path[2] == "registry-auth"
}
