-- Grounded in qmoosa-pqc-mlkem-protocol (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_mlkem_protocolUnitCostWei : Nat := 100000
def qmoosa_pqc_mlkem_protocolMaxCap : Nat := 10000
def qmoosa_pqc_mlkem_protocolDecimals : Nat := 18
inductive QmoosaPqcMlkemProtocolErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
