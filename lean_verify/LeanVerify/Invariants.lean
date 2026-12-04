import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_mlkem_protocolSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_mlkem_protocolMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
