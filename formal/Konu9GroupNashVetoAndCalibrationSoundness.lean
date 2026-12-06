/-!
# Konu9GroupNashVetoAndCalibrationSoundness.lean

Paket: KOMUTAN-DALGA-20261206-06-dorg5525 | Konu: KONU-9-MIKRO-URUN-KREDI (Kol-2)
Tarih: 2026-12-06 | Para birimi kurali: Yalniz USD (sifir chr36).

## 1. NEYI EVRENSEL OLARAK KANITLAR (Kapsam ve Evrensel Garantiler)
Bu dosya, KONU-9 mikro-urun (TasteTwin grup sofra/oneri motoru, kesin butce koruyucusu,
hakem dis-kanit kalibrasyon kapisi ve Hamilton tam sayi kota dagitici) cekirdegi icin
tum dogal sayi (`Nat`), tam sayi (`Int`), Boole (`Bool`) ve sonlu liste (`List`) girdileri
uzerinde evrensel niceleyicili (`forall`) 15 yapisal teoremi kanitlar:
- Grup 1 (Birlesim Alerjen/Veto ve Kesin Butce Degismezleri):
  * T1 `union_veto_monotone`: Gruba yeni konuk eklendiginde veto birlesiminin daralmadigi
    ve elenen urunun grup birlesiminde de kesin elendigi.
  * T2 `all_guests_safe_iff_no_veto`: Keyfi konuk listesi (`List`) uzerinde yapisal
    tumevarimla, urunun grup icin guvenli olmasinin ancak ve ancak gruptaki hicbir konugun
    alerjen/iz vetosuna takilmamasina denk oldugu.
  * T3 `slate_budget_conservation_exact`: `spent <= budget` kosulu altinda
    `spent + (budget - spent) = budget` kesin korunumu ve tum alt-kalemlerin tavan altinda kalmasi.
  * T4 `strict_floor_budget_guard`: `exact_spent <= floor_budget` ve `floor_budget <= raw_budget`
    altinda `exact_spent <= raw_budget` gecisliligi ve guvenlik marji korunumu.
- Grup 2 (Log-siz Kesin Tamsayi Nash Pazarlik Carpimi ve Rawlsian Leximin Fallback):
  * T5 `nash_surplus_pos_iff_all_strictly_above_disagreement`: Iki ve uc konuklu fazlalarda
    kesilmis Nash carpiminin pozitif olmasinin tum konuklarin anlasmazlik esigini kesin
    asmasina denk oldugu ve tek bir `u_i <= d_i` durumunda carpimin `0` oldugu.
  * T6 `nash_product_strict_pareto_monotone`: Dogrusal olmayan iki konuklu Nash carpiminda
    kesin Pareto iyilesmesinin carpimi kesin buyuttugu.
  * T7 `nash_product_symmetric`: Nash carpiminin konuk siralamasina gore degismezligi.
  * T8 `nash_product_scale_covariant`: Pozitif olcek `c > 0` altinda Nash carpim siralamasinin
    birim-olcek degismezligi (Nash kovaryans aksiyomu).
  * T9 `nash_beats_utilitarian_minority_crush`: Faydaci toplami esit (`2 * m`) iki adaydan
    esit paylasimli `(m, m)` adayinin azinligi ezen `(m - k, m + k)` adayini `0 < k <= m`
    icin kesin yendigi (`m * m - k * k < m * m`).
  * T10 `rawlsian_min_lower_bound`: Rawlsian `min` alt siniri ve `min u1 u2 < min v1 v2`
    durumunda en kotu durumdaki konugun kesin iyilestigi.
- Grup 3 (KONU-9 Dis-Kanit Hakem Kapisi ve Hamilton Kota Korunumu):
  * T11 `external_evidence_gate_blocks_internal_churn`: 0..3 olcekli `(kanit, yenilik, kullanilabilirlik)`
    puanlamasinda `dis_kanit = false` iken `yenilik <= 1` tavaninin toplami `<= 7 < 8`
    sinirinda tuttugu ve `ADAY` (`>= 8`) esigini kesin olarak kapattigi.
  * T12 `hamilton_deficit_bounds`: `n` alicili agirlikli ve esit-payli Hamilton tam sayi
    kota bolmesinde toplam taban eksiginin `0 <= deficit` ve `deficit < n` sinirinda kaldigi.
- Grup 4 (Ek Evrensel Genellestirmeler):
  * T13 `union_bitmask_veto_monotone`: Dogal sayi bit-maskesi alerjen birlesim monotonlugu.
  * T14 `nash_list_product_pos_iff_all_strictly_above`: `N` konuklu liste Nash carpimi denkligi.
  * T15 `external_evidence_strictly_unlocks_novelty_above_cap`: Dis kanit varliginin
    `1 < yenilik` rejimi icin toplam puani kesin arttirdigi.

Sifir `sorry`, sifir ozel aksiyom ve sifir sonlu-nokta tablo kontrolu kullanilmistir.

## 2. NEYI KANITLAMAZ (Model Sinirlari ve Durust Kapsam Beyani)
- Bu dosya IEEE-754 kayan nokta (`Float`) aritmetigindeki yuvarlama hatalarini, alt-akis
  (`underflow`) veya logaritmik yaklasim sapmalarini KANITLAMAZ; model yalnizca kesin
  dogal sayi ve tam sayi (`Nat` / `Int`) cebiri uzerinde tanimlidir.
- Gercek dunya kullanici/konuk damak tadi dagilimlarini, ampirik talep esnekligini,
  mutfak ici fiziksel capraz bulasma olcum belirsizliklerini veya dis odeme saglayici
  ag gecikmelerini (USD tahsilat/iade suresi) KANITLAMAZ.
- Yalnizca deterministik karar cekirdeginin cebirsel ve mantiksal sozlesme saglamligini
  (`formal specification soundness`) kanitlar.
-/

namespace Konu9GroupNashVetoAndCalibrationSoundness

/-! ## Grup 1: Birlesim Alerjen/Veto ve Kesin Butce Degismezleri -/

/-- Bir urunun veto bayragi altinda guvenli olup olmadigi (`true` = guvenli, `false` = elendi). -/
def isSafeUnderVeto (veto : Bool) : Bool := !veto

/-- T1: Gruba yeni konuk eklendiginde yasakli alerjen/veto kumesi daralmaz ve elenen urun birlesimde de kesin elenir. -/
theorem union_veto_monotone :
    ∀ (v1 v2 : Bool),
      v1 = true →
      (v1 || v2) = true ∧ isSafeUnderVeto (v1 || v2) = false := by
  intro v1 v2 hv1
  subst hv1
  exact ⟨rfl, rfl⟩

#print axioms union_veto_monotone

/-- Konuk listesinde en az bir konugun urunu veto edip etmedigi. -/
def anyGuestVetoes {α : Type} (vetoOf : α → Bool) : List α → Bool
  | [] => false
  | g :: gs => vetoOf g || anyGuestVetoes vetoOf gs

/-- Konuk listesindeki tum konuklar icin urunun guvenli olup olmadigi. -/
def allGuestsSafe {α : Type} (vetoOf : α → Bool) : List α → Bool
  | [] => true
  | g :: gs => (!vetoOf g) && allGuestsSafe vetoOf gs

/-- T2: Liste tumevarimiyla, bir urunun grup icin guvenli olmasi ancak ve ancak hicbir konugun vetosuna takilmamasina denktir. -/
theorem all_guests_safe_iff_no_veto :
    ∀ {α : Type} (vetoOf : α → Bool) (guests : List α),
      (allGuestsSafe vetoOf guests = true ↔ anyGuestVetoes vetoOf guests = false) ∧
      (allGuestsSafe vetoOf guests = true ↔ ∀ g, g ∈ guests → vetoOf g = false) := by
  intro α vetoOf guests
  induction guests with
  | nil =>
    refine ⟨⟨fun _ => rfl, fun _ => rfl⟩, ⟨?_, fun _ => rfl⟩⟩
    intro _ g hmem
    cases hmem
  | cons hd tl ih =>
    rcases ih with ⟨ih_bool, ih_mem⟩
    cases hhd : vetoOf hd
    · simp only [allGuestsSafe, anyGuestVetoes, hhd, Bool.not_false, Bool.true_and, Bool.false_or]
      refine ⟨ih_bool, ?_⟩
      constructor
      · intro hsafe g hmem
        cases hmem with
        | head => exact hhd
        | tail _ htl => exact (ih_mem.mp hsafe) g htl
      · intro hall
        apply ih_mem.mpr
        intro g htl
        exact hall g (List.Mem.tail hd htl)
    · simp only [allGuestsSafe, anyGuestVetoes, hhd, Bool.not_true, Bool.false_and, Bool.true_or]
      refine ⟨⟨(fun h => Bool.noConfusion h), (fun h => Bool.noConfusion h)⟩, ?_⟩
      constructor
      · intro h
        exact Bool.noConfusion h
      · intro hall
        have hfalse : vetoOf hd = false := hall hd (List.Mem.head tl)
        rw [hhd] at hfalse
        exact Bool.noConfusion hfalse

#print axioms all_guests_safe_iff_no_veto

/-- Alt-kalem tutar listesinin kesin dogal sayi toplami. -/
def listSum : List Nat → Nat
  | [] => 0
  | x :: xs => x + listSum xs

/-- Yardimci tumevarim lemmasi: listedeki her alt-kalem liste toplamindan kucuk veya esittir. -/
theorem mem_le_listSum :
    ∀ (items : List Nat) (x : Nat), x ∈ items → x ≤ listSum items := by
  intro items
  induction items with
  | nil =>
    intro x hmem
    cases hmem
  | cons hd tl ih =>
    intro x hmem
    simp only [listSum]
    cases hmem with
    | head => omega
    | tail _ htl =>
      have hle := ih x htl
      omega

/-- T3: Harcanan tutar butce tavanini asmadiginda kalan bakiye ile toplam tam korunur ve alt-kalemler tavan altinda kalir. -/
theorem slate_budget_conservation_exact :
    ∀ (items : List Nat) (spent budget : Nat),
      spent = listSum items →
      spent ≤ budget →
      spent + (budget - spent) = budget ∧
      listSum items ≤ budget ∧
      (∀ x, x ∈ items → x ≤ budget) := by
  intro items spent budget hsum hle
  refine ⟨by omega, by omega, ?_⟩
  intro x hx
  have hitem := mem_le_listSum items x hx
  omega

#print axioms slate_budget_conservation_exact

/-- T4: Kesin harcama taban butceyi asmadiginda ve taban butce ham butceyi asmadiginda gecislilik ve marj esitsizligi korunur. -/
theorem strict_floor_budget_guard :
    ∀ (exact_spent floor_budget raw_budget : Nat),
      exact_spent ≤ floor_budget →
      floor_budget ≤ raw_budget →
      exact_spent ≤ raw_budget ∧
      raw_budget - floor_budget ≤ raw_budget - exact_spent := by
  intro exact_spent floor_budget raw_budget h1 h2
  omega

#print axioms strict_floor_budget_guard

/-! ## Grup 2: Log-siz Kesin Tamsayi Nash Pazarlik Carpimi ve Rawlsian Leximin Fallback -/

/-- Iki konuklu kesilmis (log-siz) tam sayi Nash pazarlik carpimi. -/
def nashProduct2 (u1 d1 u2 d2 : Nat) : Nat :=
  (u1 - d1) * (u2 - d2)

/-- Uc konuklu kesilmis (log-siz) tam sayi Nash pazarlik carpimi. -/
def nashProduct3 (u1 d1 u2 d2 u3 d3 : Nat) : Nat :=
  (u1 - d1) * (u2 - d2) * (u3 - d3)

/-- T5: Iki ve uc konuklu kesilmis Nash carpimi ancak ve ancak tum konuklar anlasmazlik esigini kesin astiginda pozitiftir; herhangi biri altinda kalirsa sifirlanir. -/
theorem nash_surplus_pos_iff_all_strictly_above_disagreement :
    ∀ (u1 d1 u2 d2 u3 d3 : Nat),
      ((u1 - d1) * (u2 - d2) > 0 ↔ (d1 < u1 ∧ d2 < u2)) ∧
      ((u1 ≤ d1 ∨ u2 ≤ d2) → (u1 - d1) * (u2 - d2) = 0) ∧
      ((u1 - d1) * (u2 - d2) * (u3 - d3) > 0 ↔ (d1 < u1 ∧ d2 < u2 ∧ d3 < u3)) ∧
      ((u1 ≤ d1 ∨ u2 ≤ d2 ∨ u3 ≤ d3) → (u1 - d1) * (u2 - d2) * (u3 - d3) = 0) := by
  intro u1 d1 u2 d2 u3 d3
  refine ⟨?_, ?_, ?_, ?_⟩
  · constructor
    · intro hpos
      by_cases h1 : d1 < u1
      · by_cases h2 : d2 < u2
        · exact ⟨h1, h2⟩
        · have hz : u2 - d2 = 0 := by omega
          rw [hz, Nat.mul_zero] at hpos
          omega
      · have hz : u1 - d1 = 0 := by omega
        rw [hz, Nat.zero_mul] at hpos
        omega
    · intro ⟨h1, h2⟩
      exact Nat.mul_pos (by omega) (by omega)
  · intro hveto
    rcases hveto with h1 | h2
    · have hz : u1 - d1 = 0 := by omega
      rw [hz, Nat.zero_mul]
    · have hz : u2 - d2 = 0 := by omega
      rw [hz, Nat.mul_zero]
  · constructor
    · intro hpos
      by_cases h1 : d1 < u1
      · by_cases h2 : d2 < u2
        · by_cases h3 : d3 < u3
          · exact ⟨h1, h2, h3⟩
          · have hz : u3 - d3 = 0 := by omega
            rw [hz, Nat.mul_zero] at hpos
            omega
        · have hz : u2 - d2 = 0 := by omega
          rw [hz, Nat.mul_zero, Nat.zero_mul] at hpos
          omega
      · have hz : u1 - d1 = 0 := by omega
        rw [hz, Nat.zero_mul, Nat.zero_mul] at hpos
        omega
    · intro ⟨h1, h2, h3⟩
      exact Nat.mul_pos (Nat.mul_pos (by omega) (by omega)) (by omega)
  · intro hveto
    rcases hveto with h1 | h2 | h3
    · have hz : u1 - d1 = 0 := by omega
      rw [hz, Nat.zero_mul, Nat.zero_mul]
    · have hz : u2 - d2 = 0 := by omega
      rw [hz, Nat.mul_zero, Nat.zero_mul]
    · have hz : u3 - d3 = 0 := by omega
      rw [hz, Nat.mul_zero]

#print axioms nash_surplus_pos_iff_all_strictly_above_disagreement

/-- T6: Dogrusal olmayan Nash carpimi icin kesin Pareto monotonlugu (`d1 < u1`, `d2 < u2`, `u1 < u1'`, `u2 <= u2'`). -/
theorem nash_product_strict_pareto_monotone :
    ∀ (u1 u1' d1 u2 u2' d2 : Nat),
      d1 < u1 →
      d2 < u2 →
      u1 < u1' →
      u2 ≤ u2' →
      (u1 - d1) * (u2 - d2) < (u1' - d1) * (u2' - d2) := by
  intro u1 u1' d1 u2 u2' d2 hd1 hd2 hu1 hu2
  have hs1 : u1 - d1 < u1' - d1 := by omega
  have hs2 : u2 - d2 ≤ u2' - d2 := by omega
  have hpos2 : 0 < u2 - d2 := by omega
  have hstep1 : (u1 - d1) * (u2 - d2) < (u1' - d1) * (u2 - d2) :=
    Nat.mul_lt_mul_of_pos_right hs1 hpos2
  have hstep2 : (u1' - d1) * (u2 - d2) ≤ (u1' - d1) * (u2' - d2) :=
    Nat.mul_le_mul_left (u1' - d1) hs2
  exact Nat.lt_of_lt_of_le hstep1 hstep2

#print axioms nash_product_strict_pareto_monotone

/-- T7: Nash carpiminin konuk sirasi degismezligi (simetri aksiyomu). -/
theorem nash_product_symmetric :
    ∀ (u1 d1 u2 d2 : Nat),
      (u1 - d1) * (u2 - d2) = (u2 - d2) * (u1 - d1) := by
  intro u1 d1 u2 d2
  exact Nat.mul_comm (u1 - d1) (u2 - d2)

#print axioms nash_product_symmetric

/-- T8: Pozitif olcek `c > 0` altinda Nash carpimi siralamasinin birim-olcek kovaryansi. -/
theorem nash_product_scale_covariant :
    ∀ (c s1 s2 t1 t2 : Nat),
      0 < c →
      ((c * s1) * (c * s2) < (c * t1) * (c * t2) ↔ s1 * s2 < t1 * t2) := by
  intro c s1 s2 t1 t2 hc
  have hlhs : (c * s1) * (c * s2) = (c * c) * (s1 * s2) := by
    rw [Nat.mul_assoc, Nat.mul_left_comm s1 c s2, ← Nat.mul_assoc]
  have hrhs : (c * t1) * (c * t2) = (c * c) * (t1 * t2) := by
    rw [Nat.mul_assoc, Nat.mul_left_comm t1 c t2, ← Nat.mul_assoc]
  rw [hlhs, hrhs]
  have hcc : 0 < c * c := Nat.mul_pos hc hc
  constructor
  · intro hscaled
    by_cases hlt : s1 * s2 < t1 * t2
    · exact hlt
    · have hge : t1 * t2 ≤ s1 * s2 := by omega
      have hm : (c * c) * (t1 * t2) ≤ (c * c) * (s1 * s2) :=
        Nat.mul_le_mul_left (c * c) hge
      omega
  · intro hlt
    exact Nat.mul_lt_mul_of_pos_left hlt hcc

#print axioms nash_product_scale_covariant

/-- T9: Esit faydaci toplamli (`2 * m`) iki adaydan esit paylasimli `(m, m)` adayi, azinligi ezen `(m - k, m + k)` adayini `0 < k <= m` icin kesin yener. -/
theorem nash_beats_utilitarian_minority_crush :
    ∀ (m k : Nat),
      0 < k →
      k ≤ m →
      (m - k) + (m + k) = 2 * m ∧
      (m - k) * (m + k) = m * m - k * k ∧
      m * m - k * k < m * m ∧
      (m - k) * (m + k) < m * m := by
  intro m k hk_pos hk_le
  have hsum : (m - k) + (m + k) = 2 * m := by omega
  have hcancel : (m - k) + k = m := by omega
  have hsq_add : (m - k) * (m + k) + k * k = m * m := by
    calc
      (m - k) * (m + k) + k * k
          = ((m - k) * m + (m - k) * k) + k * k := by rw [Nat.mul_add]
      _ = (m - k) * m + ((m - k) * k + k * k) := by rw [Nat.add_assoc]
      _ = (m - k) * m + ((m - k) + k) * k := by rw [← Nat.add_mul]
      _ = (m - k) * m + m * k := by rw [hcancel]
      _ = (m - k) * m + k * m := by rw [Nat.mul_comm m k]
      _ = ((m - k) + k) * m := by rw [← Nat.add_mul]
      _ = m * m := by rw [hcancel]
  have hk2_pos : 0 < k * k := Nat.mul_pos hk_pos hk_pos
  have hk2_le : k * k ≤ m * m := Nat.mul_le_mul hk_le hk_le
  refine ⟨hsum, by omega, by omega, by omega⟩

#print axioms nash_beats_utilitarian_minority_crush

/-- T10: Rawlsian en-kotu-durum alt siniri ve `min u1 u2 < min v1 v2` altinda her konugun eski minimumun uzerine cikmasi. -/
theorem rawlsian_min_lower_bound :
    ∀ (u1 u2 v1 v2 : Int),
      (min u1 u2 ≤ u1 ∧ min u1 u2 ≤ u2) ∧
      (min u1 u2 < min v1 v2 → min u1 u2 < v1 ∧ min u1 u2 < v2) := by
  intro u1 u2 v1 v2
  omega

#print axioms rawlsian_min_lower_bound

/-! ## Grup 3: KONU-9 Dis-Kanit Hakem Kapisi ve Hamilton Kota Korunumu -/

/-- Dis kanit yokken yenilik puanina en cok 1 tavan kurali uygulayan hakem bileseni. -/
def effectiveNovelty (dis_kanit : Bool) (yenilik : Nat) : Nat :=
  if dis_kanit then yenilik else min yenilik 1

/-- 0..3 olcekli `(kanit, yenilik, kullanilabilirlik)` toplam hakem puani. -/
def refereeTotalScore (dis_kanit : Bool) (kanit yenilik kullanilabilirlik : Nat) : Nat :=
  kanit + effectiveNovelty dis_kanit yenilik + kullanilabilirlik

/-- ADAY gecis kapisi: toplam puan en az 8 olmalidir. -/
def isCandidateAday (dis_kanit : Bool) (kanit yenilik kullanilabilirlik : Nat) : Bool :=
  if 8 ≤ refereeTotalScore dis_kanit kanit yenilik kullanilabilirlik then true else false

/-- T11: Dis kanit yokken (`dis_kanit = false`) ic devinim yenilik tavani (`<= 1`) nedeniyle en cok `7 < 8` alir ve `ADAY` olamaz. -/
theorem external_evidence_gate_blocks_internal_churn :
    ∀ (dis_kanit : Bool) (kanit yenilik kullanilabilirlik : Nat),
      kanit ≤ 3 →
      yenilik ≤ 3 →
      kullanilabilirlik ≤ 3 →
      dis_kanit = false →
      effectiveNovelty dis_kanit yenilik ≤ 1 ∧
      refereeTotalScore dis_kanit kanit yenilik kullanilabilirlik ≤ 7 ∧
      refereeTotalScore dis_kanit kanit yenilik kullanilabilirlik < 8 ∧
      isCandidateAday dis_kanit kanit yenilik kullanilabilirlik = false := by
  intro dis_kanit kanit yenilik kullanilabilirlik hk hy hu hdis
  subst hdis
  dsimp [isCandidateAday, refereeTotalScore, effectiveNovelty]
  refine ⟨by omega, by omega, by omega, ?_⟩
  by_cases h8 : 8 ≤ kanit + min yenilik 1 + kullanilabilirlik
  · omega
  · simp [h8]

#print axioms external_evidence_gate_blocks_internal_churn

/-- Agirlikli Hamilton kota bolmesinde taban paylarinin toplami. -/
def hamiltonFloorSum (total W : Nat) : List Nat → Nat
  | [] => 0
  | w :: ws => (total * w) / W + hamiltonFloorSum total W ws

/-- Agirlikli Hamilton kota bolmesinde kalan paylarinin toplami. -/
def hamiltonRemSum (total W : Nat) : List Nat → Nat
  | [] => 0
  | w :: ws => (total * w) % W + hamiltonRemSum total W ws

/-- Yardimci tumevarim lemmasi: Agirlikli Hamilton Oklid bolme ozdesligi. -/
theorem hamilton_weighted_euclid_identity :
    ∀ (total W : Nat) (weights : List Nat),
      W * hamiltonFloorSum total W weights + hamiltonRemSum total W weights =
        total * listSum weights := by
  intro total W weights
  induction weights with
  | nil =>
    simp [hamiltonFloorSum, hamiltonRemSum, listSum]
  | cons w ws ih =>
    simp only [hamiltonFloorSum, hamiltonRemSum, listSum]
    have hdiv : W * ((total * w) / W) + (total * w) % W = total * w :=
      Nat.div_add_mod (total * w) W
    have hmul1 : W * ((total * w) / W + hamiltonFloorSum total W ws) =
        W * ((total * w) / W) + W * hamiltonFloorSum total W ws :=
      Nat.mul_add W ((total * w) / W) (hamiltonFloorSum total W ws)
    have hmul2 : total * (w + listSum ws) = total * w + total * listSum ws :=
      Nat.mul_add total w (listSum ws)
    omega

/-- Yardimci tumevarim lemmasi: Bos olmayan `n` alicili kalan toplami `n * W` degerinden kesin kucuktur. -/
theorem hamilton_rem_sum_strict_upper :
    ∀ (total W : Nat) (weights : List Nat),
      0 < W →
      0 < weights.length →
      hamiltonRemSum total W weights < weights.length * W := by
  intro total W weights hW
  induction weights with
  | nil =>
    intro hlen
    simp at hlen
  | cons w ws ih =>
    intro _hlen
    have hmod : (total * w) % W < W := Nat.mod_lt (total * w) hW
    cases ws with
    | nil =>
      simp only [hamiltonRemSum, List.length_cons, List.length_nil, Nat.zero_add, Nat.one_mul, Nat.add_zero]
      exact hmod
    | cons u us =>
      have hpos_tl : 0 < (u :: us).length := by simp
      have ih_tl : hamiltonRemSum total W (u :: us) < (u :: us).length * W := ih hpos_tl
      have hlen_mul : (w :: u :: us).length * W = (u :: us).length * W + W := by
        simp only [List.length_cons]
        exact Nat.succ_mul (u :: us).length W
      have hstep : hamiltonRemSum total W (w :: u :: us) =
          (total * w) % W + hamiltonRemSum total W (u :: us) := rfl
      rw [hstep]
      omega

/-- T12: `n` alici icin hem agirlikli hem esit-payli Hamilton tam sayi kota bolmesinde toplam taban eksigi `0 <= deficit` ve `deficit < n` sinirindadir. -/
theorem hamilton_deficit_bounds :
    ∀ (total n W : Nat) (weights : List Nat),
      weights.length = n →
      0 < n →
      W = listSum weights →
      0 < W →
      hamiltonFloorSum total W weights ≤ total ∧
      0 ≤ total - hamiltonFloorSum total W weights ∧
      total - hamiltonFloorSum total W weights < n ∧
      0 ≤ total - n * (total / n) ∧
      total - n * (total / n) < n := by
  intro total n W weights hlen hn hW_eq hW_pos
  have hid : W * hamiltonFloorSum total W weights + hamiltonRemSum total W weights = total * W := by
    have h0 := hamilton_weighted_euclid_identity total W weights
    rw [← hW_eq] at h0
    exact h0
  have hcomm : total * W = W * total := Nat.mul_comm total W
  have hrem_lt : hamiltonRemSum total W weights < n * W := by
    rw [← hlen]
    exact hamilton_rem_sum_strict_upper total W weights hW_pos (by omega)
  have hfloor_le : hamiltonFloorSum total W weights ≤ total := by
    by_cases hle : hamiltonFloorSum total W weights ≤ total
    · exact hle
    · have hgt : total + 1 ≤ hamiltonFloorSum total W weights := by omega
      have hmul_gt : W * (total + 1) ≤ W * hamiltonFloorSum total W weights :=
        Nat.mul_le_mul_left W hgt
      have hmul_expand : W * (total + 1) = W * total + W * 1 := Nat.mul_add W total 1
      have hm1 : W * 1 = W := Nat.mul_one W
      omega
  have hdef_lt : total - hamiltonFloorSum total W weights < n := by
    by_cases hlt : total - hamiltonFloorSum total W weights < n
    · exact hlt
    · have hge : n ≤ total - hamiltonFloorSum total W weights := by omega
      have hmul_ge : W * n ≤ W * (total - hamiltonFloorSum total W weights) :=
        Nat.mul_le_mul_left W hge
      have hsub_mul : W * (total - hamiltonFloorSum total W weights) +
          W * hamiltonFloorSum total W weights = W * total := by
        rw [← Nat.mul_add]
        have hadd : (total - hamiltonFloorSum total W weights) +
            hamiltonFloorSum total W weights = total := by omega
        rw [hadd]
      have hnw : W * n = n * W := Nat.mul_comm W n
      omega
  have heq_div : n * (total / n) + total % n = total := Nat.div_add_mod total n
  have heq_mod : total % n < n := Nat.mod_lt total hn
  exact ⟨hfloor_le, Nat.zero_le _, hdef_lt, Nat.zero_le _, by omega⟩

#print axioms hamilton_deficit_bounds

/-! ## Grup 4: Bit-Maskesi Veto, N-Konuklu Liste Nash ve Kanit Monotonlugu Uzantilari -/

/-- T13: Dogal sayi bit-maskesi alerjen/iz kontrolunde gruba yeni konuk eklemek hicbir cakismayi kaybetmez. -/
theorem union_bitmask_veto_monotone :
    ∀ (itemMask g1Mask g2Mask : Nat),
      itemMask &&& g1Mask ≠ 0 →
      itemMask &&& (g1Mask ||| g2Mask) ≠ 0 := by
  intro itemMask g1Mask g2Mask hne hzero
  apply hne
  apply Nat.eq_of_testBit_eq
  intro i
  have hz : (itemMask &&& (g1Mask ||| g2Mask)).testBit i = false := by
    simp [hzero]
  simp only [Nat.testBit_and, Nat.testBit_or, Nat.zero_testBit] at hz ⊢
  cases hi : itemMask.testBit i <;>
    cases hg1 : g1Mask.testBit i <;>
    cases hg2 : g2Mask.testBit i <;>
    simp_all

#print axioms union_bitmask_veto_monotone

/-- `N` konuklu `(u_i, d_i)` listesi uzerinde kesilmis tam sayi Nash carpimi. -/
def nashListProduct : List (Nat × Nat) → Nat
  | [] => 1
  | p :: ps => (p.1 - p.2) * nashListProduct ps

/-- T14: Keyfi uzunluktaki konuk listesinde kesilmis Nash carpimi ancak ve ancak tum konuklar anlasmazlik esigini kesin astiginda pozitiftir. -/
theorem nash_list_product_pos_iff_all_strictly_above :
    ∀ (guests : List (Nat × Nat)),
      0 < nashListProduct guests ↔ ∀ p, p ∈ guests → p.2 < p.1 := by
  intro guests
  induction guests with
  | nil =>
    simp [nashListProduct]
  | cons hd tl ih =>
    simp only [nashListProduct]
    constructor
    · intro hpos p hp
      by_cases hhd : hd.2 < hd.1
      · cases hp with
        | head => exact hhd
        | tail _ htl =>
          by_cases htail_pos : 0 < nashListProduct tl
          · exact (ih.mp htail_pos) p htl
          · have htz : nashListProduct tl = 0 := by omega
            rw [htz, Nat.mul_zero] at hpos
            omega
      · have hz : hd.1 - hd.2 = 0 := by omega
        rw [hz, Nat.zero_mul] at hpos
        omega
    · intro hall
      have hhd : hd.2 < hd.1 := hall hd (List.Mem.head tl)
      have htl : 0 < nashListProduct tl := by
        apply ih.mpr
        intro p hp
        exact hall p (List.Mem.tail hd hp)
      exact Nat.mul_pos (by omega) htl

#print axioms nash_list_product_pos_iff_all_strictly_above

/-- T15: Dis kanit eklenmesi hakem toplam puanini asla dusurmez ve `1 < yenilik` rejiminde kesin arttirir. -/
theorem external_evidence_strictly_unlocks_novelty_above_cap :
    ∀ (kanit yenilik kullanilabilirlik : Nat),
      refereeTotalScore false kanit yenilik kullanilabilirlik ≤
        refereeTotalScore true kanit yenilik kullanilabilirlik ∧
      (1 < yenilik →
        refereeTotalScore false kanit yenilik kullanilabilirlik <
          refereeTotalScore true kanit yenilik kullanilabilirlik) := by
  intro kanit yenilik kullanilabilirlik
  dsimp [refereeTotalScore, effectiveNovelty]
  omega

#print axioms external_evidence_strictly_unlocks_novelty_above_cap

end Konu9GroupNashVetoAndCalibrationSoundness
