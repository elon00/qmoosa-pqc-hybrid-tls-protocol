-- Grounded in qmoosa-pqc-hybrid-tls-protocol (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_protocolUnitCostWei : Nat := 100000
def qmoosa_pqc_hybrid_tls_protocolMaxCap : Nat := 10000
def qmoosa_pqc_hybrid_tls_protocolDecimals : Nat := 18
inductive QmoosaPqcHybridTlsProtocolErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
