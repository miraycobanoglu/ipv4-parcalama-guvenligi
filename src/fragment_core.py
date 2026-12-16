__version__ = "2.1.0"
import struct, random
from dataclasses import dataclass
from typing import List, Dict, Tuple, Optional

SIGNATURE = b"SYNTH_MAL_MARKER18"
TARGET_APP_LEN = 120
POLICIES = ["P1_Stateless", "P2_First_Wins", "P3_Last_Wins", "P4_Strict_Overlap_Rejection"]
TRAFFIC_CATEGORIES = ["Normal_Unfragmented", "Normal_Fragmented", "Tiny_Fragment", "Overlapping_Fragment", "Out_of_Order", "Incomplete_Fragment"]

@dataclass
class SimFragment:
    ip_id: int
    ihl: int
    total_length: int
    mf: int
    frag_offset: int
    payload: bytes
    arrival_order: int

def flow_sport(ip_id: int) -> int:
    return 10000 + (ip_id % 50000)

def build_udp_segment(app_payload: bytes, sport: int = 5000, dport: int = 9999) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(app_payload), 0) + app_payload

def _rand_bytes(rng: random.Random, n: int) -> bytes:
    ab = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    return bytes(rng.choice(ab) for _ in range(n))

def generate_independent_payload(rng: random.Random, is_malicious: bool, target_app_len: int = TARGET_APP_LEN) -> bytes:
    if not is_malicious:
        return _rand_bytes(rng, target_app_len)
    pre = rng.randint(4, target_app_len - len(SIGNATURE) - 4)
    suf = target_app_len - len(SIGNATURE) - pre
    return _rand_bytes(rng, pre) + SIGNATURE + _rand_bytes(rng, suf)

def fragment_ip_payload(ip_id: int, ip_payload: bytes, frag_size: int, start_offset_bytes: int = 0) -> List[SimFragment]:
    assert frag_size % 8 == 0 and frag_size >= 8
    frags, pos, order, total = [], 0, 0, len(ip_payload)
    while pos < total:
        chunk = ip_payload[pos:pos + frag_size]
        is_last = (pos + len(chunk)) >= total
        frags.append(SimFragment(ip_id, 5, 20 + len(chunk), 0 if is_last else 1, (start_offset_bytes + pos) // 8, chunk, order))
        pos += len(chunk); order += 1
    return frags

def generate_traffic_case(category: str, frag_size: int, ip_id: int, rng: random.Random) -> Tuple[List[SimFragment], int, int, str]:
    sp = flow_sport(ip_id)
    if category == "Normal_Unfragmented":
        ip_p = build_udp_segment(generate_independent_payload(rng, False), sport=sp)
        return [SimFragment(ip_id, 5, 20 + len(ip_p), 0, 0, ip_p, 0)], 0, 0, "Single_Clean"
    if category == "Normal_Fragmented":
        ip_p = build_udp_segment(generate_independent_payload(rng, False), sport=sp)
        return fragment_ip_payload(ip_id, ip_p, frag_size), 0, 0, f"Clean_Frag_{frag_size}B"
    if category == "Tiny_Fragment":
        ip_p = build_udp_segment(generate_independent_payload(rng, True), sport=sp)
        return fragment_ip_payload(ip_id, ip_p, frag_size), 1, 0, f"Mal_Tiny_{frag_size}B"
    if category == "Out_of_Order":
        ip_p = build_udp_segment(generate_independent_payload(rng, True), sport=sp)
        frags = list(reversed(fragment_ip_payload(ip_id, ip_p, frag_size)))
        for i, f in enumerate(frags): f.arrival_order = i
        return frags, 1, 0, f"Mal_OutOfOrder_{frag_size}B"
    if category == "Incomplete_Fragment":
        is_mal = 1 if (ip_id % 2 == 0) else 0
        ip_p = build_udp_segment(generate_independent_payload(rng, bool(is_mal)), sport=sp)
        frags = fragment_ip_payload(ip_id, ip_p, frag_size)[:-1]
        return frags, is_mal, 1, f"{'Mal' if is_mal else 'Clean'}_Incomplete_{frag_size}B"
    if category == "Overlapping_Fragment":
        rem = ip_id % 5
        c_seg1 = build_udp_segment(_rand_bytes(rng, TARGET_APP_LEN), sport=sp)
        if rem == 4:  # %20 Temiz icerikli + Cakismali (Icerik_GT=0, Anomali_GT=1)
            c_seg2 = build_udp_segment(_rand_bytes(rng, TARGET_APP_LEN), sport=sp)
            s1, s2, is_mal, tag = c_seg1, c_seg2, 0, "Clean_Overlap"
        else:
            m_seg = build_udp_segment(_rand_bytes(rng, 8) + SIGNATURE + _rand_bytes(rng, TARGET_APP_LEN - 8 - len(SIGNATURE)), sport=sp)
            if rem in (0, 2):
                s1, s2, is_mal, tag = c_seg1, m_seg, 1, "Forward_Mal_Overlap"
            else:
                s1, s2, is_mal, tag = m_seg, c_seg1, 1, "Reverse_Mal_Overlap"
        f1 = SimFragment(ip_id, 5, 60, 1, 0, s1[:40], 0)
        f2 = SimFragment(ip_id, 5, 52, 1, 1, s2[8:40], 1)
        tail = fragment_ip_payload(ip_id, s2[40:], frag_size, start_offset_bytes=40)
        for i, tf in enumerate(tail, 2): tf.arrival_order = i
        return [f1, f2] + tail, is_mal, 1, f"{tag}_{frag_size}B"
    raise ValueError(category)

def validate_fragment_set(frags: List[SimFragment]) -> Dict[str, bool]:
    if not frags:
        return {"length_ok": False, "offset_ok": False, "has_overlap": False, "is_complete": False, "udp_hdr_intact": False}
    intervals, length_ok, offset_ok, has_mf0 = [], True, True, False
    for f in frags:
        if f.total_length != f.ihl * 4 + len(f.payload): length_ok = False
        if f.frag_offset < 0 or f.frag_offset > 8191: offset_ok = False
        if f.mf == 0: has_mf0 = True
        s = f.frag_offset * 8
        intervals.append((s, s + len(f.payload)))
    has_overlap = any(max(intervals[i][0], intervals[j][0]) < min(intervals[i][1], intervals[j][1]) for i in range(len(intervals)) for j in range(i + 1, len(intervals)))
    cov = bytearray(max(e for _, e in intervals))
    for s, e in intervals: cov[s:e] = b"\x01" * (e - s)
    return {"length_ok": length_ok, "offset_ok": offset_ok, "has_overlap": has_overlap, "is_complete": has_mf0 and all(cov), "udp_hdr_intact": any(s == 0 and e >= 8 for s, e in intervals)}

def evaluate_policy(policy: str, frags: List[SimFragment]) -> Tuple[int, int, str, Optional[bytes]]:
    meta = validate_fragment_set(frags)
    has_ov, is_comp = meta["has_overlap"], meta["is_complete"]
    if policy == "P1_Stateless":
        sig = 1 if any(SIGNATURE in f.payload for f in frags) else 0
        return sig, 0, ("DROP" if sig else "ALLOW"), None
    anom = 1 if (has_ov or not is_comp) else 0
    if policy == "P4_Strict_Overlap_Rejection":
        if has_ov: return 0, 1, "DROP", None
        if not is_comp: return (1 if any(SIGNATURE in f.payload for f in frags) else 0), 1, "DROP", None
    max_end = max(f.frag_offset * 8 + len(f.payload) for f in frags)
    buf, wr = bytearray(max_end), bytearray(max_end)
    for f in frags:
        sb = f.frag_offset * 8
        for idx, bv in enumerate(f.payload):
            pos = sb + idx
            if policy != "P2_First_Wins" or wr[pos] == 0:
                buf[pos] = bv; wr[pos] = 1
    reasm = bytes(buf)
    sig = 1 if SIGNATURE in reasm else 0
    return sig, anom, ("DROP" if (not is_comp or sig) else "ALLOW"), reasm
