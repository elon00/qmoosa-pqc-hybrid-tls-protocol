import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_pqc_hybrid_tls_protocol_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_pqc_hybrid_tls_protocolMint st amt val = none := by
  simp [qmoosa_pqc_hybrid_tls_protocolMint, hLock]

theorem qmoosa_pqc_hybrid_tls_protocol_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_pqc_hybrid_tls_protocolUnitCostWei) : qmoosa_pqc_hybrid_tls_protocolMint st amt val = none := by
  unfold qmoosa_pqc_hybrid_tls_protocolMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_pqc_hybrid_tls_protocol_zero_owner_rejected (st : ContractState) :
    qmoosa_pqc_hybrid_tls_protocolAcceptOwner st 0 = none := by
  simp [qmoosa_pqc_hybrid_tls_protocolAcceptOwner]
end LeanVerify
