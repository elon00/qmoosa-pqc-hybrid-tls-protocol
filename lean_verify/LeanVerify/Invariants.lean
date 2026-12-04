import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_protocolSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_hybrid_tls_protocolMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
