__version__ = "2.1.0"
import json, random, unittest
from fragment_core import generate_traffic_case, validate_fragment_set, evaluate_policy

class TestIPv4FragmentationValidation(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(42)

    def test_01_single_unfragmented_packet(self):
        frags, mal, anom, _ = generate_traffic_case("Normal_Unfragmented", 64, 1001, self.rng)
        v = validate_fragment_set(frags)
        self.assertEqual((len(frags), frags[0].mf, frags[0].frag_offset, mal, anom), (1, 0, 0, 0, 0))
        self.assertTrue(v["length_ok"] and v["offset_ok"] and v["is_complete"] and v["udp_hdr_intact"] and not v["has_overlap"])

    def test_02_tiny_8B_and_64B_real_fragmentation(self):
        f8, _, _, _ = generate_traffic_case("Tiny_Fragment", 8, 1002, self.rng)
        f64, _, _, _ = generate_traffic_case("Tiny_Fragment", 64, 1003, self.rng)
        self.assertEqual((len(f8), len(f64)), (16, 2))
        self.assertEqual([f.frag_offset for f in f64], [0, 8])
        self.assertTrue(validate_fragment_set(f8)["udp_hdr_intact"] and validate_fragment_set(f64)["is_complete"])

    def test_03_stateless_evasion_on_tiny_fragment(self):
        frags, _, _, _ = generate_traffic_case("Tiny_Fragment", 8, 1004, self.rng)
        self.assertEqual(evaluate_policy("P1_Stateless", frags)[:3], (0, 0, "ALLOW"))
        self.assertEqual(evaluate_policy("P4_Strict_Overlap_Rejection", frags)[:3], (1, 0, "DROP"))

    def test_04_forward_and_reverse_overlap_asymmetry(self):
        f_fwd, m_f, a_f, _ = generate_traffic_case("Overlapping_Fragment", 16, 2000, self.rng)
        self.assertEqual((m_f, a_f), (1, 1))
        self.assertEqual(evaluate_policy("P2_First_Wins", f_fwd)[2], "ALLOW")
        self.assertEqual(evaluate_policy("P3_Last_Wins", f_fwd)[2], "DROP")
        self.assertEqual(evaluate_policy("P4_Strict_Overlap_Rejection", f_fwd)[:3], (0, 1, "DROP"))
        f_rev, m_r, a_r, _ = generate_traffic_case("Overlapping_Fragment", 16, 2001, self.rng)
        self.assertEqual((m_r, a_r), (1, 1))
        self.assertEqual(evaluate_policy("P2_First_Wins", f_rev)[2], "DROP")
        self.assertEqual(evaluate_policy("P3_Last_Wins", f_rev)[2], "ALLOW")

    def test_05_out_of_order_reassembly(self):
        frags, _, _, _ = generate_traffic_case("Out_of_Order", 16, 3001, self.rng)
        self.assertGreater(frags[0].frag_offset, frags[-1].frag_offset)
        self.assertEqual(evaluate_policy("P4_Strict_Overlap_Rejection", frags)[:3], (1, 0, "DROP"))

    def test_06_incomplete_64B_clean_and_malicious_independence(self):
        f_mal, m1, a1, _ = generate_traffic_case("Incomplete_Fragment", 64, 4000, self.rng)
        f_cln, m0, a0, _ = generate_traffic_case("Incomplete_Fragment", 64, 4001, self.rng)
        self.assertEqual((m1, a1, m0, a0), (1, 1, 0, 1))
        self.assertFalse(validate_fragment_set(f_mal)["is_complete"] or validate_fragment_set(f_cln)["is_complete"])

    def test_07_clean_overlap_label_independence(self):
        f_cln_ov, m0, a1, tag = generate_traffic_case("Overlapping_Fragment", 16, 2004, self.rng)
        self.assertEqual((m0, a1), (0, 1))
        self.assertIn("Clean_Overlap", tag)
        self.assertEqual(evaluate_policy("P2_First_Wins", f_cln_ov)[:3], (0, 1, "ALLOW"))
        self.assertEqual(evaluate_policy("P4_Strict_Overlap_Rejection", f_cln_ov)[:3], (0, 1, "DROP"))

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestIPv4FragmentationValidation)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    rep = {"aciklama": "Paket Gecerlilik ve Politika Birim Testleri", "toplam_test": res.testsRun, "basarili": res.testsRun - len(res.failures) - len(res.errors), "hatali": len(res.failures) + len(res.errors), "tum_testler_gecti": res.wasSuccessful()}
    json.dump(rep, open("results/birim_testi_raporu.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
