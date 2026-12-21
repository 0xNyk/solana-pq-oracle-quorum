-- Formal verification of the Solana Post-Quantum Oracle & Bridge Guardian Quorum Verifier.
-- Verified with Lean 4 (zero sorry, zero custom axioms).

namespace PqOracleQuorum

structure GuardianSet where
  setIndex : Nat
  threshold : Nat
  guardianCount : Nat
  otsUsed : Nat -> Nat -> Bool
  hValid : 1 <= threshold ∧ threshold <= guardianCount ∧ guardianCount <= 19

structure PriceFeed where
  exists_ : Bool
  publishTime : Nat
  lastSetIndex : Nat
  price : Int

structure PendingVaa where
  vaaHash : Nat
  emitterChain : Nat
  emitterAddr : Nat
  sequence : Nat
  setIndex : Nat
  verified : Nat -> Bool
  verifiedCount : Nat
  finalized : Bool

structure VaaReceiptKey where
  emitterChain : Nat
  emitterAddr : Nat
  sequence : Nat
  deriving DecidableEq

structure ProtocolState where
  priceFeed : PriceFeed
  finalizedReceipts : VaaReceiptKey -> Bool

def markOts (f : Nat -> Nat -> Bool) (g idx : Nat) : Nat -> Nat -> Bool :=
  fun g' idx' => if g' = g && idx' = idx then true else f g' idx'

def markGuardian (f : Nat -> Bool) (g : Nat) : Nat -> Bool :=
  fun g' => if g' = g then true else f g'

def markReceipt (f : VaaReceiptKey -> Bool) (k : VaaReceiptKey) : VaaReceiptKey -> Bool :=
  fun k' => if k' = k then true else f k'

/-- Single guardian signature acceptance step on a PendingVaa accumulator. -/
def stepPostVaaSig
    (gs : GuardianSet)
    (p : PendingVaa)
    (g : Nat)
    (otsIdx : Nat)
    (pqValid : Bool) : Option (GuardianSet × PendingVaa) :=
  if !p.finalized
     && p.setIndex = gs.setIndex
     && g < gs.guardianCount
     && otsIdx < 8
     && !p.verified g
     && !gs.otsUsed g otsIdx
     && pqValid then
    some (
      { gs with otsUsed := markOts gs.otsUsed g otsIdx },
      { p with verified := markGuardian p.verified g, verifiedCount := p.verifiedCount + 1 }
    )
  else
    none

/-- FinalizeVaa step with threshold and permanent emitter+sequence replay check. -/
def stepFinalizeVaa
    (gs : GuardianSet)
    (p : PendingVaa)
    (st : ProtocolState) : Option (PendingVaa × ProtocolState) :=
  let key : VaaReceiptKey := ⟨p.emitterChain, p.emitterAddr, p.sequence⟩
  if !p.finalized
     && p.setIndex = gs.setIndex
     && p.verifiedCount >= gs.threshold
     && !st.finalizedReceipts key then
    some (
      { p with finalized := true },
      { st with finalizedReceipts := markReceipt st.finalizedReceipts key }
    )
  else
    none

/-- VerifyPriceUpdate step with threshold, monotonic publish_time, and epoch non-regression. -/
def stepVerifyPriceUpdate
    (gs : GuardianSet)
    (pf : PriceFeed)
    (distinctValidCount : Nat)
    (newTime : Nat)
    (newPrice : Int) : Option PriceFeed :=
  if distinctValidCount >= gs.threshold
     && (!pf.exists_ || (newTime > pf.publishTime && gs.setIndex >= pf.lastSetIndex)) then
    some {
      exists_ := true,
      publishTime := newTime,
      lastSetIndex := gs.setIndex,
      price := newPrice
    }
  else
    none

-- =========================================================================
-- PROVEN INVARIANTS (8 theorems, zero sorry, zero custom axioms)
-- =========================================================================

/-- Theorem 1: Duplicate guardian submission is impossible (rejected across chunks or batches). -/
theorem duplicate_guardian_rejected
    (gs : GuardianSet) (p : PendingVaa) (g otsIdx : Nat) (pqValid : Bool)
    (hDup : p.verified g = true) :
    stepPostVaaSig gs p g otsIdx pqValid = none := by
  simp [stepPostVaaSig, hDup]

/-- Theorem 2: OTS key reuse by any guardian is impossible. -/
theorem ots_reuse_rejected
    (gs : GuardianSet) (p : PendingVaa) (g otsIdx : Nat) (pqValid : Bool)
    (hUsed : gs.otsUsed g otsIdx = true) :
    stepPostVaaSig gs p g otsIdx pqValid = none := by
  simp [stepPostVaaSig, hUsed]

/-- Theorem 3: Invalid PQ signature can never advance verifiedCount. -/
theorem invalid_pq_sig_rejected
    (gs : GuardianSet) (p : PendingVaa) (g otsIdx : Nat) :
    stepPostVaaSig gs p g otsIdx false = none := by
  simp [stepPostVaaSig]

/-- Theorem 4: Every accepted guardian signature marks both guardian bitmap and OTS bit and increments count by exactly 1. -/
theorem accepted_sig_marks_guardian_and_ots
    (gs gs' : GuardianSet) (p p' : PendingVaa) (g otsIdx : Nat) (pqValid : Bool)
    (h : stepPostVaaSig gs p g otsIdx pqValid = some (gs', p')) :
    p'.verified g = true ∧ gs'.otsUsed g otsIdx = true ∧ p'.verifiedCount = p.verifiedCount + 1 := by
  unfold stepPostVaaSig at h
  split at h
  · injection h with hpair
    have hgs : gs' = { gs with otsUsed := markOts gs.otsUsed g otsIdx } := by
      exact (Prod.mk.inj hpair).1.symm
    have hp : p' = { p with verified := markGuardian p.verified g, verifiedCount := p.verifiedCount + 1 } := by
      exact (Prod.mk.inj hpair).2.symm
    subst hgs; subst hp
    simp [markGuardian, markOts]
  · contradiction

/-- Theorem 5: Threshold soundness - VAA finalization is impossible below threshold. -/
theorem finalize_below_threshold_impossible
    (gs : GuardianSet) (p : PendingVaa) (st : ProtocolState)
    (hBelow : p.verifiedCount < gs.threshold) :
    stepFinalizeVaa gs p st = none := by
  unfold stepFinalizeVaa
  have hNotGe : ¬(p.verifiedCount >= gs.threshold) := Nat.not_le.mpr hBelow
  simp [hNotGe]

/-- Theorem 6: Permanent emitter + sequence anti-replay - a finalized receipt key can never be finalized again. -/
theorem vaa_replay_impossible
    (gs : GuardianSet) (p : PendingVaa) (st : ProtocolState)
    (hSeen : st.finalizedReceipts ⟨p.emitterChain, p.emitterAddr, p.sequence⟩ = true) :
    stepFinalizeVaa gs p st = none := by
  simp [stepFinalizeVaa, hSeen]

/-- Theorem 7: Finalization permanently records the receipt key in ProtocolState. -/
theorem finalize_records_permanent_receipt
    (gs : GuardianSet) (p p' : PendingVaa) (st st' : ProtocolState)
    (h : stepFinalizeVaa gs p st = some (p', st')) :
    p'.finalized = true ∧ st'.finalizedReceipts ⟨p.emitterChain, p.emitterAddr, p.sequence⟩ = true := by
  unfold stepFinalizeVaa at h
  dsimp only at h
  split at h
  · injection h with hpair
    have hp : p' = { p with finalized := true } := (Prod.mk.inj hpair).1.symm
    have hst : st' = { st with finalizedReceipts := markReceipt st.finalizedReceipts ⟨p.emitterChain, p.emitterAddr, p.sequence⟩ } :=
      (Prod.mk.inj hpair).2.symm
    subst hp; subst hst
    simp [markReceipt]
  · contradiction

/-- Theorem 8: Price feed freshness - stale or equal publish_time rollbacks are always rejected on initialized feeds. -/
theorem stale_price_rollback_rejected
    (gs : GuardianSet) (pf : PriceFeed) (cnt newTime : Nat) (newPrice : Int)
    (hExists : pf.exists_ = true)
    (hStale : newTime <= pf.publishTime) :
    stepVerifyPriceUpdate gs pf cnt newTime newPrice = none := by
  unfold stepVerifyPriceUpdate
  have hNotGt : ¬(newTime > pf.publishTime) := Nat.not_lt.mpr hStale
  simp [hExists, hNotGt]

#print axioms duplicate_guardian_rejected
#print axioms ots_reuse_rejected
#print axioms invalid_pq_sig_rejected
#print axioms accepted_sig_marks_guardian_and_ots
#print axioms finalize_below_threshold_impossible
#print axioms vaa_replay_impossible
#print axioms finalize_records_permanent_receipt
#print axioms stale_price_rollback_rejected

end PqOracleQuorum
