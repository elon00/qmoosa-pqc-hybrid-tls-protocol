import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_protocolInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_pqc_hybrid_tls_protocolMint qmoosa_pqc_hybrid_tls_protocolInit 2 (2 * qmoosa_pqc_hybrid_tls_protocolUnitCostWei)).isSome = true := by decide
example : qmoosa_pqc_hybrid_tls_protocolMint { qmoosa_pqc_hybrid_tls_protocolInit with locked := 2 } 1 qmoosa_pqc_hybrid_tls_protocolUnitCostWei = none := by decide
example : qmoosa_pqc_hybrid_tls_protocolAcceptOwner qmoosa_pqc_hybrid_tls_protocolInit 0 = none := by decide
end LeanVerify
