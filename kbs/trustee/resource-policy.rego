# The KBS resource policy, built into Trustee in place of its default.rego.
# It releases nothing until the triton plugin exists. platform_ok holds the platform rules
# that every later allow rule must also meet. min_tcb is the lowest value of each component
# in MIN_SEAL_TCB in triton-kbs-init: the claims name no product. The init enforces each row.
package policy

import rego.v1

default allow := false

min_tcb := {"bootloader": 2, "tee": 0, "snp": 6, "microcode": 88}

platform_ok if {
	cpu := input.submods.cpu0
	cpu.ear_status == "affirming"
	cpu.ear_attester_claims.tee == "snp"
	claims := cpu.ear_attester_claims.claims
	claims.policy_debug_allowed == false
	claims.policy_migrate_ma == false
	claims.reported_tcb_bootloader >= min_tcb.bootloader
	claims.reported_tcb_tee >= min_tcb.tee
	claims.reported_tcb_snp >= min_tcb.snp
	claims.reported_tcb_microcode >= min_tcb.microcode
}
