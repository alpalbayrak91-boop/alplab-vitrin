"""Comprehensive Unittest Suite for TasteTwin TT011 Group Nash Menu Optimizer & CLI Integration.

Covers:
1..16) Core TT011 engine, EU-14 direct/trace union veto, personal tags, exact Decimal USD caps,
       Pythagorean Nash vs Arithmetic Mean minority protection, exact rational scale invariance,
       Centered Order-2 Vendi VS_2 diversity, Rawlsian Leximin fallback, exact combinatorial audit,
       2..12 guest bounds, strict JSON / bool / NaN / negative / 0x24 fail-closed guards,
       RFC 8785 JCS SHA-256 receipts, and python3 -O -W error optimized execution.
17..21) Main tastetwin.py integration: AUDIT_RULE_METADATA['TT011'], optimize_group_menu alias,
        CLI `tastetwin group-menu --demo` and `--input` with JCS receipts & SARIF v2.1.0,
        infeasible/error exit codes, and 10-rule backward compatibility on `audit-catalog --sarif`.
"""
from __future__ import annotations

import ast
import io
import json
import math
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from decimal import Decimal
from fractions import Fraction

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tastetwin as tt  # noqa: E402
from tastetwin_group_nash_menu import (  # noqa: E402
    FORBIDDEN_CURRENCY_CODEPOINT,
    MAX_GUESTS,
    MIN_GUESTS,
    RULE_ID_TT011,
    build_demo_group_menu_payload,
    compare_rawlsian_leximin,
    compute_exact_nash_product,
    load_group_menu_json_strict,
    optimize_group_menu,
    optimize_group_nash_menu,
)


def _sample_catalog() -> list[dict]:
    return [
        {
            "id": "yuzu_sorbet",
            "name": "Yuzu Citrus Sorbet",
            "vec": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            "price_usd": "4.20",
            "allergens": [],
            "may_contain": [],
            "tags": ["vegan", "kosher", "cold"],
        },
        {
            "id": "smoked_tea",
            "name": "Lapsang Smoked Tea",
            "vec": [0.0, 1.0, 0.0, 0.0, 0.0, 0.0],
            "price_usd": "3.50",
            "allergens": [],
            "may_contain": [],
            "tags": ["vegan", "kosher", "hot"],
        },
        {
            "id": "praline_torte",
            "name": "Hazelnut Praline Torte",
            "vec": [0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
            "price_usd": "5.80",
            "allergens": ["hazelnuts", "whey"],
            "may_contain": ["spelt"],
            "tags": ["dessert"],
        },
        {
            "id": "jasmine_jelly",
            "name": "Jasmine Blossom Jelly",
            "vec": [0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            "price_usd": "3.90",
            "allergens": [],
            "may_contain": ["arachis_oil"],
            "tags": ["vegan", "kosher", "cold"],
        },
        {
            "id": "cardamom_poached_pear",
            "name": "Cardamom Poached Pear",
            "vec": [0.0, 0.0, 0.0, 0.0, 1.0, 0.0],
            "price_usd": "4.60",
            "allergens": [],
            "may_contain": [],
            "tags": ["vegan", "kosher", "warm"],
        },
        {
            "id": "kombu_broth",
            "name": "Roasted Kombu Sipping Broth",
            "vec": [0.0, 0.0, 0.0, 0.0, 0.0, 1.0],
            "price_usd": "3.80",
            "allergens": [],
            "may_contain": [],
            "tags": ["vegan", "kosher", "umami"],
        },
    ]


class TestTasteTwinGroupNashMenuTT011(unittest.TestCase):
    def test_01_source_hygiene_zero_0x24_and_zero_ast_assert(self) -> None:
        core_path = SRC_DIR / "tastetwin.py"
        mod_path = SRC_DIR / "tastetwin_group_nash_menu.py"
        test_path = pathlib.Path(__file__).resolve()
        forbidden_byte = bytes([FORBIDDEN_CURRENCY_CODEPOINT])
        forbidden_token = "chr" + "(" + "36" + ")"
        for p in (core_path, mod_path, test_path):
            raw = p.read_bytes()
            self.assertEqual(raw.count(forbidden_byte), 0, msg=f"Forbidden 0x24 byte in {p.name}")
            text = raw.decode("utf-8")
            self.assertNotIn(forbidden_token, text, msg=f"Forbidden token in {p.name}")
            tree = ast.parse(text, filename=str(p))
            assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            self.assertEqual(len(assert_nodes), 0, msg=f"ast.Assert found in {p.name}")

    def test_02_eu14_multi_guest_union_direct_allergen_veto(self) -> None:
        guests = [
            {
                "id": "g1",
                "name": "Ada",
                "vec": [0.6, 0.4, 0.5, 0.0, 0.0, 0.0],
                "exclude_allergens": ["whey"],
            },
            {
                "id": "g2",
                "name": "Bora",
                "vec": [0.4, 0.6, 0.5, 0.0, 0.0, 0.0],
                "exclude_allergens": ["spelt"],
            },
            {
                "id": "g3",
                "name": "Cem",
                "vec": [0.5, 0.0, 0.5, 0.0, 0.6, 0.0],
                "exclude_allergens": ["tahini"],
            },
        ]
        cat = _sample_catalog() + [
            {
                "id": "halva_bite",
                "name": "Sesame Halva Bite",
                "vec": [0.5, 0.5, 0.5, 0.0, 0.5, 0.0],
                "price_usd": "2.50",
                "allergens": ["sesame_seeds"],
                "may_contain": [],
                "tags": ["vegan", "kosher"],
            }
        ]
        res = optimize_group_nash_menu(
            guests,
            cat,
            "13.00",
            min_items=2,
            max_items=3,
            include_receipt=True,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["safety_proof"]["zero_allergen_leaks"])
        self.assertEqual(
            res["safety_proof"]["union_excluded_allergens"],
            ["cereals_gluten", "milk", "sesame"],
        )
        selected_ids = {m["id"] for m in res["menu"]}
        self.assertNotIn("praline_torte", selected_ids)
        self.assertNotIn("halva_bite", selected_ids)

    def test_03_may_contain_trace_undeclared_and_malformed_allergen_veto(self) -> None:
        guests = [
            {
                "id": "g1",
                "vec": [0.5, 0.0, 0.0, 0.8, 0.0, 0.0],
                "exclude_allergens": ["peanuts"],
            },
            {
                "id": "g2",
                "vec": [0.5, 0.5, 0.0, 0.5, 0.0, 0.0],
                "exclude_allergens": [],
            },
        ]
        cat = [
            {
                "id": "trace_peanut",
                "name": "Trace Peanut Item",
                "vec": [0.6, 0.2, 0.0, 0.8, 0.0, 0.0],
                "price_usd": "3.00",
                "allergens": [],
                "may_contain": ["arachis_oil"],
            },
            {
                "id": "undeclared_item",
                "name": "Undeclared Allergen Item",
                "vec": [0.6, 0.2, 0.0, 0.8, 0.0, 0.0],
                "price_usd": "3.00",
                "allergens": None,
                "may_contain": [],
            },
            {
                "id": "malformed_trace",
                "name": "Malformed Trace Item",
                "vec": [0.6, 0.2, 0.0, 0.8, 0.0, 0.0],
                "price_usd": "3.00",
                "allergens": [],
                "may_contain": ["\u200b"],
            },
            {
                "id": "clean_citrus",
                "name": "Clean Citrus",
                "vec": [1.0, 0.2, 0.0, 0.0, 0.0, 0.0],
                "price_usd": "3.00",
                "allergens": [],
                "may_contain": [],
            },
        ]
        res = optimize_group_nash_menu(guests, cat, "10.00", min_items=1, max_items=2)
        self.assertTrue(res["ok"])
        self.assertEqual([m["id"] for m in res["menu"]], ["clean_citrus"])
        reasons_map = {f["id"]: f["reasons"] for f in res["filtered_out"]}
        self.assertIn("ALLERGEN_TRACE:peanuts", reasons_map["trace_peanut"])
        self.assertIn("ALLERGEN_UNDECLARED", reasons_map["undeclared_item"])
        self.assertIn("MAY_CONTAIN_MALFORMED_ELEMENT", reasons_map["malformed_trace"])

    def test_04_personal_tag_prohibitions_and_requirements_union(self) -> None:
        guests = [
            {
                "id": "g1",
                "vec": [1.0, 0.5, 0.0, 0.0, 0.0, 0.0],
                "exclude_tags": ["alcohol"],
                "required_tags": ["vegan"],
            },
            {
                "id": "g2",
                "vec": [0.5, 1.0, 0.0, 0.0, 0.0, 0.0],
                "forbidden_tags": ["caffeine"],
                "required_tags": ["kosher"],
            },
        ]
        cat = [
            {
                "id": "rum_sorbet",
                "name": "Rum Citrus Sorbet",
                "vec": [1.0, 0.5, 0.0, 0.0, 0.0, 0.0],
                "price_usd": "4.00",
                "allergens": [],
                "tags": ["vegan", "kosher", "alcohol"],
            },
            {
                "id": "espresso_tonic",
                "name": "Espresso Tonic",
                "vec": [0.5, 1.0, 0.0, 0.0, 0.0, 0.0],
                "price_usd": "4.00",
                "allergens": [],
                "tags": ["vegan", "kosher", "caffeine"],
            },
            {
                "id": "non_kosher_tart",
                "name": "Vegan Tart",
                "vec": [0.8, 0.8, 0.0, 0.0, 0.0, 0.0],
                "price_usd": "4.00",
                "allergens": [],
                "tags": ["vegan"],
            },
            {
                "id": "herb_infusion",
                "name": "Kosher Vegan Herb Infusion",
                "vec": [0.7, 0.7, 0.0, 0.0, 0.0, 0.0],
                "price_usd": "4.00",
                "allergens": [],
                "tags": ["vegan", "kosher"],
            },
        ]
        res = optimize_group_nash_menu(guests, cat, "8.00", min_items=1, max_items=2)
        self.assertTrue(res["ok"])
        self.assertEqual([m["id"] for m in res["menu"]], ["herb_infusion"])
        self.assertTrue(res["safety_proof"]["zero_tag_violations"])

    def test_05_exact_decimal_usd_budget_boundary_and_overage_rejection(self) -> None:
        guests = [
            {"id": "g1", "vec": [1.0, 0.5, 0.0, 0.0, 0.0, 0.0]},
            {"id": "g2", "vec": [0.5, 1.0, 0.0, 0.0, 0.0, 0.0]},
        ]
        cat = [
            {"id": "a", "name": "A", "vec": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0], "price_usd": 0.10, "allergens": []},
            {"id": "b", "name": "B", "vec": [0.0, 1.0, 0.0, 0.0, 0.0, 0.0], "price_usd": 0.20, "allergens": []},
        ]
        res_ok = optimize_group_nash_menu(guests, cat, Decimal("0.30"), min_items=2, max_items=2)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["budget_proof"]["total_cost_usd"], "0.3000")
        self.assertEqual(res_ok["budget_proof"]["remaining_budget_usd"], "0.0000")

        res_fail = optimize_group_nash_menu(guests, cat, "0.2999", min_items=2, max_items=2)
        self.assertFalse(res_fail["ok"])
        self.assertEqual(res_fail["reason"], "BUDGET_INFEASIBLE")
        self.assertEqual(res_fail["findings"][0]["rule_id"], RULE_ID_TT011)

    def test_06_nash_product_vs_arithmetic_mean_minority_protection_counterexample(self) -> None:
        guests = [
            {"id": "maj_1", "vec": [1, 0, 0, 0, 0, 0]},
            {"id": "maj_2", "vec": [1, 0, 0, 0, 0, 0]},
            {"id": "minority_3", "vec": [0, 1, 0, 0, 0, 0]},
        ]
        cat = [
            {
                "id": "majority_steamroller",
                "name": "Majority Steamroller Dish",
                "vec": [1, 0, 0, 0, 0, 0],
                "price_usd": "5.00",
                "allergens": [],
            },
            {
                "id": "fair_fusion",
                "name": "Balanced Fusion Dish",
                "vec": [8, 15, 0, 0, 0, 0],
                "price_usd": "5.00",
                "allergens": [],
            },
        ]
        res = optimize_group_nash_menu(
            guests,
            cat,
            "5.00",
            min_items=1,
            max_items=1,
            diversity_lambda=0,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["regime"], "nash_bargaining")
        self.assertEqual([m["id"] for m in res["menu"]], ["fair_fusion"])
        comp = res["utilitarian_comparison"]
        self.assertTrue(comp["computed"])
        self.assertEqual(comp["arithmetic_mean_bundle_ids"], ["majority_steamroller"])
        self.assertEqual(comp["nash_bundle_ids"], ["fair_fusion"])
        self.assertGreater(comp["arithmetic_mean_avg_utility"], comp["nash_avg_utility"])
        self.assertEqual(comp["arithmetic_mean_min_guest_utility"], 0.0)
        self.assertAlmostEqual(comp["nash_min_guest_utility"], 8.0 / 17.0, places=5)
        self.assertTrue(comp["avoids_minority_crush"])

    def test_07_scale_invariance_of_exact_rational_nash_product_with_vendi(self) -> None:
        base_guests = [
            {"id": "g1", "vec": [1, 1, 0, 0], "disagreement_utility": "1/10", "utility_scale": 1},
            {"id": "g2", "vec": [0, 1, 1, 0], "disagreement_utility": "1/8", "utility_scale": 1},
            {"id": "g3", "vec": [1, 0, 1, 1], "disagreement_utility": "1/20", "utility_scale": 1},
        ]
        scales = [Fraction(3, 1), Fraction(11, 2), Fraction(17, 5)]
        scaled_guests = [
            {
                "id": g["id"],
                "vec": g["vec"],
                "disagreement_utility": Fraction(g["disagreement_utility"]) * s,
                "utility_scale": s,
            }
            for g, s in zip(base_guests, scales)
        ]
        cat = [
            {"id": "d1", "name": "D1", "vec": [1, 0, 0, 0], "price_usd": "3.00", "allergens": []},
            {"id": "d2", "name": "D2", "vec": [0, 1, 0, 0], "price_usd": "3.00", "allergens": []},
            {"id": "d3", "name": "D3", "vec": [0, 0, 1, 0], "price_usd": "3.00", "allergens": []},
            {"id": "d4", "name": "D4", "vec": [1, 1, 1, 0], "price_usd": "3.50", "allergens": []},
        ]
        r_base = optimize_group_nash_menu(
            base_guests,
            cat,
            "7.00",
            min_items=2,
            max_items=2,
            diversity_lambda="2/5",
            affinity_mode="dot",
        )
        r_scaled = optimize_group_nash_menu(
            scaled_guests,
            cat,
            "7.00",
            min_items=2,
            max_items=2,
            diversity_lambda="2/5",
            affinity_mode="dot",
        )
        self.assertTrue(r_base["ok"])
        self.assertTrue(r_scaled["ok"])
        self.assertEqual([m["id"] for m in r_base["menu"]], [m["id"] for m in r_scaled["menu"]])
        self.assertEqual(r_base["exact_audit"]["exact_bundle_ids"], r_scaled["exact_audit"]["exact_bundle_ids"])
        expected_factor = scales[0] * scales[1] * scales[2]
        self.assertEqual(
            Fraction(r_scaled["nash_welfare"]["nash_vendi_objective_rational"]),
            Fraction(r_base["nash_welfare"]["nash_vendi_objective_rational"]) * expected_factor,
        )

    def test_08_centered_vendi_diversity_selects_orthogonal_over_clone_courses(self) -> None:
        guests = [
            {"id": "g1", "vec": [1, 1, 1, 0]},
            {"id": "g2", "vec": [1, 1, 1, 0]},
        ]
        cat_clones_only = [
            {"id": "c1", "name": "Clone 1", "vec": [1.0, 0.01, 0.0, 0.0], "price_usd": "2.00", "allergens": []},
            {"id": "c2", "name": "Clone 2", "vec": [1.0, 0.02, 0.0, 0.0], "price_usd": "2.00", "allergens": []},
            {"id": "c3", "name": "Clone 3", "vec": [1.0, 0.03, 0.0, 0.0], "price_usd": "2.00", "allergens": []},
        ]
        res_collapse = optimize_group_nash_menu(
            guests,
            cat_clones_only,
            "9.00",
            min_items=3,
            max_items=3,
            diversity_lambda="0.50",
            min_damped_vs2=1.8,
        )
        self.assertFalse(res_collapse["ok"])
        self.assertEqual(res_collapse["reason"], "CLONE_MIRAGE_DISPERSION_COLLAPSE")

        cat_mixed = [
            {"id": "ax1_a", "name": "Axis1 A", "vec": [1.0, 0.0, 0.0, 0.0], "price_usd": "3.00", "allergens": []},
            {"id": "ax1_b", "name": "Axis1 B", "vec": [1.0, 0.0, 0.0, 0.0], "price_usd": "3.00", "allergens": []},
            {"id": "ax2", "name": "Axis2", "vec": [0.0, 1.0, 0.0, 0.0], "price_usd": "3.00", "allergens": []},
            {"id": "ax3", "name": "Axis3", "vec": [0.0, 0.0, 1.0, 0.0], "price_usd": "3.00", "allergens": []},
        ]
        res_div3 = optimize_group_nash_menu(
            guests,
            cat_mixed,
            "9.00",
            min_items=3,
            max_items=3,
            diversity_lambda="0.50",
            affinity_mode="dot",
            min_damped_vs2=1.95,
        )
        self.assertTrue(res_div3["ok"])
        self.assertEqual({m["id"] for m in res_div3["menu"]}, {"ax1_a", "ax2", "ax3"})
        self.assertGreaterEqual(res_div3["diversity_metrics"]["damped_vs2"], 1.99)

        res_div2 = optimize_group_nash_menu(
            guests,
            cat_mixed[:3],
            "6.00",
            min_items=2,
            max_items=2,
            diversity_lambda="0.50",
            affinity_mode="dot",
        )
        self.assertTrue(res_div2["ok"])
        self.assertIn("ax2", {m["id"] for m in res_div2["menu"]})

    def test_09_rawlsian_leximin_fallback_when_positive_nash_surplus_empty(self) -> None:
        guests = [
            {"id": "g1", "vec": [1, 0, 0], "disagreement_utility": "2", "utility_scale": "1/10"},
            {"id": "g2", "vec": [0, 1, 0], "disagreement_utility": "2", "utility_scale": "1/10"},
            {"id": "g3", "vec": [0, 0, 1], "disagreement_utility": "2", "utility_scale": "1/10"},
        ]
        cat = [
            {"id": "unbalanced", "name": "Unbalanced", "vec": [1, 18, 18], "price_usd": "4.00", "allergens": []},
            {"id": "egalitarian_a", "name": "Egalitarian A", "vec": [9, 10, 10], "price_usd": "4.00", "allergens": []},
            {"id": "egalitarian_b", "name": "Egalitarian B", "vec": [9, 10, 12], "price_usd": "4.00", "allergens": []},
        ]
        res = optimize_group_nash_menu(
            guests,
            cat,
            "4.00",
            min_items=1,
            max_items=1,
            affinity_mode="dot",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["regime"], "rawlsian_leximin_fallback")
        self.assertEqual(res["nash_welfare"]["nash_product_rational"], "0")
        self.assertEqual([m["id"] for m in res["menu"]], ["egalitarian_b"])
        self.assertEqual(res["exact_audit"]["exact_regime"], "rawlsian_leximin_fallback")
        self.assertTrue(res["exact_audit"]["greedy_matches_exact"])
        self.assertEqual(
            compare_rawlsian_leximin(
                [Fraction(-11, 10), Fraction(-10, 10), Fraction(-8, 10)],
                [Fraction(-11, 10), Fraction(-10, 10), Fraction(-10, 10)],
            ),
            1,
        )

    def test_10_exact_combinatorial_audit_parity_on_12_item_pool(self) -> None:
        guests = [
            {"id": "g1", "vec": [1.0, 0.2, 0.0, 0.4, 0.1, 0.0]},
            {"id": "g2", "vec": [0.1, 1.0, 0.3, 0.0, 0.4, 0.0]},
            {"id": "g3", "vec": [0.2, 0.0, 1.0, 0.5, 0.0, 0.3]},
            {"id": "g4", "vec": [0.0, 0.3, 0.2, 0.4, 1.0, 0.6]},
        ]
        cat = [
            {
                "id": f"item_{i:02d}",
                "name": f"Tasting Course {i:02d}",
                "vec": [
                    float(((i * 3 + 1) % 7) + 0.1),
                    float(((i * 5 + 2) % 7) + 0.1),
                    float(((i * 2 + 3) % 7) + 0.1),
                    float(((i * 4 + 1) % 7) + 0.1),
                    float(((i * 6 + 2) % 7) + 0.1),
                    float(((i + 4) % 7) + 0.1),
                ],
                "price_usd": f"{2.50 + (i % 4) * 0.75:.2f}",
                "allergens": [],
                "may_contain": [],
            }
            for i in range(12)
        ]
        res = optimize_group_nash_menu(
            guests,
            cat,
            "10.50",
            min_items=2,
            max_items=3,
            diversity_lambda="0.35",
            exact_audit_max_pool=14,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["exact_audit"]["computed"])
        self.assertEqual(res["exact_audit"]["pool_size"], 12)
        self.assertTrue(res["exact_audit"]["greedy_matches_exact"])
        self.assertAlmostEqual(res["exact_audit"]["greedy_to_exact_ratio"], 1.0, places=6)

    def test_11_guest_count_bounds_2_to_12_and_duplicate_id_rejection(self) -> None:
        cat = _sample_catalog()[:3]
        one_guest = [{"id": "g1", "vec": [1, 0, 0, 0, 0, 0]}]
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(one_guest, cat, "10.00")

        thirteen_guests = [
            {"id": f"g{i}", "vec": [1, 1, 0, 0, 0, 0]}
            for i in range(MAX_GUESTS + 1)
        ]
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(thirteen_guests, cat, "10.00")

        twelve_guests = [
            {"id": f"g{i}", "vec": [1.0, 0.5 + 0.02 * i, 0.0, 0.0, 0.2, 0.1]}
            for i in range(MAX_GUESTS)
        ]
        res_12 = optimize_group_nash_menu(twelve_guests, cat, "10.00", min_items=1, max_items=2)
        self.assertTrue(res_12["ok"])
        self.assertEqual(res_12["summary"]["guest_count"], 12)
        self.assertEqual(MIN_GUESTS, 2)

        dup_guests = [
            {"id": "same", "vec": [1, 0, 0, 0, 0, 0]},
            {"id": "same", "vec": [0, 1, 0, 0, 0, 0]},
        ]
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(dup_guests, cat, "10.00")

    def test_12_strict_json_duplicate_key_nan_and_surrogate_rejection(self) -> None:
        with self.assertRaises(ValueError):
            load_group_menu_json_strict('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            load_group_menu_json_strict('{"a": NaN}')
        with self.assertRaises(ValueError):
            load_group_menu_json_strict('{"a": Infinity}')
        with self.assertRaises(ValueError):
            load_group_menu_json_strict('{"a": -Infinity}')
        bad_currency = bytes([FORBIDDEN_CURRENCY_CODEPOINT]).decode("ascii")
        with self.assertRaises(ValueError):
            load_group_menu_json_strict('{"price": "' + bad_currency + '5.00"}')

    def test_13_fail_closed_bool_nan_negative_price_and_0x24_rejection(self) -> None:
        guests = [
            {"id": "g1", "vec": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0]},
            {"id": "g2", "vec": [0.0, 1.0, 0.0, 0.0, 0.0, 0.0]},
        ]
        base_item = {
            "id": "i1",
            "name": "Item 1",
            "vec": [1.0, 1.0, 0.0, 0.0, 0.0, 0.0],
            "price_usd": "3.00",
            "allergens": [],
        }
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [{**base_item, "price_usd": "-0.01"}], "10.00")
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [base_item], "-5.00")
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [base_item], True)
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [{**base_item, "price_usd": False}], "10.00")
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [base_item], "10.00", min_items=True)
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(
                [{"id": "g1", "vec": [True, 0, 0, 0, 0, 0]}, guests[1]],
                [base_item],
                "10.00",
            )
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [{**base_item, "price_usd": math.nan}], "10.00")
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [base_item], math.inf)
        sym = bytes([FORBIDDEN_CURRENCY_CODEPOINT]).decode("ascii")
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [{**base_item, "price_usd": sym + "3.00"}], "10.00")
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [{**base_item, "name": "Dish " + sym}], "10.00")
        with self.assertRaises(ValueError):
            optimize_group_nash_menu(guests, [{**base_item, "currency": "EUR"}], "10.00")

    def test_14_rfc8785_jcs_sha256_receipt_determinism(self) -> None:
        guests_a = [
            {"id": "g1", "name": "Guest 1", "vec": [1.0, 0.5, 0.0, 0.0, 0.0, 0.0]},
            {"id": "g2", "name": "Guest 2", "vec": [0.5, 1.0, 0.0, 0.0, 0.0, 0.0]},
        ]
        guests_b = [
            {"vec": [1.0, 0.5, 0.0, 0.0, 0.0, 0.0], "name": "Guest 1", "id": "g1"},
            {"vec": [0.5, 1.0, 0.0, 0.0, 0.0, 0.0], "name": "Guest 2", "id": "g2"},
        ]
        r1 = optimize_group_nash_menu(guests_a, _sample_catalog(), "10.00", include_receipt=True)
        r2 = optimize_group_nash_menu(guests_b, _sample_catalog(), "10.00", include_receipt=True)
        self.assertEqual(r1["receipt_sha256"], r2["receipt_sha256"])
        self.assertEqual(len(r1["receipt_sha256"]), 64)
        self.assertTrue(r1["receipt_id"].startswith("TT011-"))

        p_frac, p_int, _ = compute_exact_nash_product([Fraction(3, 4), Fraction(2, 5)], [Fraction(0), Fraction(0)])
        self.assertEqual(p_frac, Fraction(3, 10))
        self.assertGreater(p_int, 0)

    def test_15_python_dash_O_optimized_mode_fail_closed_subprocess(self) -> None:
        code = "\n".join([
            "import sys",
            "sys.path.insert(0, " + repr(str(SRC_DIR)) + ")",
            "from tastetwin_group_nash_menu import optimize_group_nash_menu, load_group_menu_json_strict",
            "if __debug__:",
            "    raise SystemExit('EXPECTED_OPTIMIZED_MODE')",
            "checks = 0",
            "for fn in [",
            "    lambda: optimize_group_nash_menu([{'id':'g1','vec':[1,0]}], [{'id':'a','name':'A','vec':[1,0],'price_usd':'1.0','allergens':[]}], '5.0'),",
            "    lambda: optimize_group_nash_menu([{'id':'g1','vec':[1,0]},{'id':'g2','vec':[0,1]}], [{'id':'a','name':'A','vec':[1,0],'price_usd':'-1.0','allergens':[]}], '5.0'),",
            "    lambda: load_group_menu_json_strict('{\"k\":1,\"k\":2}'),",
            "]:",
            "    try:",
            "        fn()",
            "        raise SystemExit('DID_NOT_FAIL_CLOSED')",
            "    except ValueError:",
            "        checks += 1",
            "print('OPT_OK', checks)",
        ])
        proc = subprocess.run(
            [sys.executable, "-O", "-W", "error", "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        self.assertIn("OPT_OK 3", proc.stdout)

    def test_16_standalone_module_cli_end_to_end_and_error_exit(self) -> None:
        mod_path = SRC_DIR / "tastetwin_group_nash_menu.py"
        payload = {
            "guests": [
                {"id": "g1", "vec": [1.0, 0.3, 0.0, 0.0, 0.2, 0.0], "exclude_allergens": ["milk"]},
                {"id": "g2", "vec": [0.2, 1.0, 0.0, 0.0, 0.3, 0.0], "exclude_allergens": ["peanuts"]},
            ],
            "catalog": _sample_catalog(),
            "max_total_budget_usd": "12.50",
            "min_items": 2,
            "max_items": 3,
        }
        with tempfile.TemporaryDirectory() as td:
            in_file = pathlib.Path(td) / "group_in.json"
            out_file = pathlib.Path(td) / "group_out.json"
            bad_file = pathlib.Path(td) / "bad_in.json"
            in_file.write_text(json.dumps(payload), encoding="utf-8")
            bad_file.write_text('{"guests": 123}', encoding="utf-8")

            proc_ok = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-W",
                    "error",
                    str(mod_path),
                    "--input",
                    str(in_file),
                    "--output",
                    str(out_file),
                    "--anchor",
                    td,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr + proc_ok.stdout)
            saved = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertTrue(saved["ok"])
            self.assertEqual(len(saved["receipt_sha256"]), 64)

            proc_bad = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-W",
                    "error",
                    str(mod_path),
                    "--input",
                    str(bad_file),
                    "--anchor",
                    td,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 1)

    def test_17_tastetwin_registry_tt011_and_optimize_group_menu_alias(self) -> None:
        self.assertIn("TT011", tt.AUDIT_RULE_METADATA)
        self.assertEqual(tt.TOOL_VERSION, "0.9.0")
        self.assertEqual(tt.SCHEMA_VERSION, "tastetwin-v0.9.0")
        self.assertIs(optimize_group_menu, optimize_group_nash_menu)

        demo = build_demo_group_menu_payload()
        r_core = tt.optimize_group_menu(demo["guests"], demo["catalog"], demo["max_total_budget_usd"], min_items=2, max_items=3)
        r_mod = optimize_group_menu(demo["guests"], demo["catalog"], demo["max_total_budget_usd"], min_items=2, max_items=3)
        self.assertTrue(r_core["ok"])
        self.assertEqual(r_core["receipt_sha256"], r_mod["receipt_sha256"])

    def test_18_tastetwin_cli_group_menu_demo_receipt_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            out_json = td_path / "demo_out.json"
            out_sarif = td_path / "demo_out.sarif"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-W",
                    "error",
                    str(SRC_DIR / "tastetwin.py"),
                    "group-menu",
                    "--demo",
                    "--receipt",
                    "--output",
                    str(out_json),
                    "--sarif",
                    str(out_sarif),
                    "--anchor",
                    str(td_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            res = json.loads(out_json.read_text(encoding="utf-8"))
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertTrue(res["ok"])
            self.assertEqual(res["rule_id"], "TT011")
            self.assertEqual(len(res["receipt_sha256"]), 64)
            self.assertTrue(res["receipt_id"].startswith("TT011-"))
            self.assertEqual(res["budget_proof"]["currency"], "USD")
            self.assertEqual(out_json.read_bytes().count(bytes([FORBIDDEN_CURRENCY_CODEPOINT])), 0)
            sarif_rules = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
            self.assertIn("TT011", sarif_rules)

    def test_19_tastetwin_cli_group_menu_json_input_and_overrides(self) -> None:
        payload = {
            "guests": [
                {"id": "g1", "vec": [1.0, 0.2, 0.0, 0.0, 0.4, 0.0], "exclude_allergens": ["whey"]},
                {"id": "g2", "vec": [0.2, 1.0, 0.0, 0.0, 0.4, 0.0], "exclude_allergens": ["arachis"]},
            ],
            "catalog": _sample_catalog(),
            "max_total_budget_usd": "15.00",
        }
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            inp = td_path / "req.json"
            out = td_path / "res.json"
            inp.write_text(json.dumps(payload), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = tt.main([
                    "group-menu",
                    "--input", str(inp),
                    "--max-budget-usd", "12.50",
                    "--min-items", "2",
                    "--max-items", "3",
                    "--require-tag", "vegan",
                    "--output", str(out),
                    "--anchor", str(td_path),
                ])
            self.assertEqual(rc, 0)
            res = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(res["ok"])
            self.assertLessEqual(Decimal(res["budget_proof"]["total_cost_usd"]), Decimal("12.50"))
            self.assertTrue(res["safety_proof"]["zero_allergen_leaks"])
            self.assertIn("vegan", res["safety_proof"]["union_required_tags"])
            self.assertEqual(len(res["receipt_sha256"]), 64)

    def test_20_tastetwin_cli_group_menu_infeasible_exit2_and_bad_args_exit1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            inp = td_path / "infeasible.json"
            sarif_p = td_path / "infeasible.sarif"
            inp.write_text(json.dumps(build_demo_group_menu_payload()), encoding="utf-8")

            buf_err1 = io.StringIO()
            with redirect_stdout(buf_err1):
                rc_neither = tt.main(["group-menu"])
            self.assertEqual(rc_neither, 1)

            buf_err2 = io.StringIO()
            with redirect_stdout(buf_err2):
                rc_both = tt.main(["group-menu", "--demo", "--input", str(inp)])
            self.assertEqual(rc_both, 1)

            buf_inf = io.StringIO()
            with redirect_stdout(buf_inf):
                rc_inf = tt.main([
                    "group-menu",
                    "--input", str(inp),
                    "--max-budget-usd", "0.50",
                    "--sarif", str(sarif_p),
                    "--anchor", str(td_path),
                ])
            self.assertEqual(rc_inf, 2)
            inf_res = json.loads(buf_inf.getvalue())
            self.assertFalse(inf_res["ok"])
            self.assertEqual(inf_res["reason"], "BUDGET_INFEASIBLE")
            sarif_doc = json.loads(sarif_p.read_text(encoding="utf-8"))
            sarif_finding_ids = [r["ruleId"] for r in sarif_doc["runs"][0]["results"]]
            self.assertIn("TT011", sarif_finding_ids)

    def test_21_backward_compat_audit_catalog_sarif_10_rules_preserved(self) -> None:
        aud = tt.audit_catalog(_sample_catalog(), min_vs2=1.0, strict_allergens=True)
        sarif_cat = tt.build_sarif_report(aud, input_uri="catalog.json")
        cat_rule_ids = [r["id"] for r in sarif_cat["runs"][0]["tool"]["driver"]["rules"]]
        self.assertEqual(len(cat_rule_ids), 10)
        self.assertNotIn("TT011", cat_rule_ids)

        grp = tt.optimize_group_menu(
            build_demo_group_menu_payload()["guests"],
            build_demo_group_menu_payload()["catalog"],
            "12.00",
        )
        sarif_grp = tt.build_sarif_report(grp, input_uri="group.json")
        grp_rule_ids = [r["id"] for r in sarif_grp["runs"][0]["tool"]["driver"]["rules"]]
        self.assertEqual(len(grp_rule_ids), 11)
        self.assertIn("TT011", grp_rule_ids)


if __name__ == "__main__":
    unittest.main()
