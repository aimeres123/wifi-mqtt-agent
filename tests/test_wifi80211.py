import struct
import tempfile
import unittest
from pathlib import Path

from wifi_mqtt_agent.explain_check import check_finding
from wifi_mqtt_agent.wifi80211 import analyze_80211, classify, parse_rsn, wifi80211_findings

OUI = b"\x00\x0f\xac"


def rsn_ie(akms, pairwise=(4,), caps=0):
    d = b"\x01\x00" + OUI + b"\x04" + struct.pack("<H", len(pairwise)) + b"".join(OUI + bytes([c]) for c in pairwise)
    d += struct.pack("<H", len(akms)) + b"".join(OUI + bytes([a]) for a in akms) + struct.pack("<H", caps)
    return bytes([48, len(d)]) + d


def beacon(bssid: bytes, ssid: str, ies: bytes = b"", privacy: bool = False) -> bytes:
    hdr = b"\x80\x00\x00\x00" + b"\xff" * 6 + bssid + bssid + b"\x00\x00"
    fixed = b"\x00" * 8 + struct.pack("<HH", 100, 0x0010 if privacy else 0x0000)
    ssid_ie = bytes([0, len(ssid)]) + ssid.encode()
    return hdr + fixed + ssid_ie + ies


def auth(bssid: bytes, algo: int, seq: int, status: int) -> bytes:
    return b"\xb0\x00\x00\x00" + bssid + bssid + bssid + b"\x00\x00" + struct.pack("<HHH", algo, seq, status)


def pcapng(frames, link=105) -> bytes:
    def blk(t, body):
        body += b"\x00" * (-len(body) % 4)
        return struct.pack("<II", t, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += blk(1, struct.pack("<HHI", link, 0, 65535))
    for i, f in enumerate(frames):
        out += blk(6, struct.pack("<IIIII", 0, 0, i, len(f), len(f)) + f)
    return out


def run(frames, link=105):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.pcapng"
        p.write_bytes(pcapng(frames, link))
        return analyze_80211(p)


class Wifi80211Tests(unittest.TestCase):
    B = b"\xaa\xbb\xcc\xdd\xee\x01"

    def test_classification(self):
        self.assertEqual(classify(parse_rsn(rsn_ie([2])[2:]), False, True), "WPA2")
        self.assertEqual(classify(parse_rsn(rsn_ie([8], caps=0xC0)[2:]), False, True), "WPA3")
        self.assertEqual(classify(parse_rsn(rsn_ie([2, 8], caps=0x80)[2:]), False, True), "WPA3_TRANSITION")
        self.assertEqual(classify(parse_rsn(rsn_ie([2], pairwise=(2,))[2:]), False, True), "WPA_TKIP")
        self.assertEqual(classify(parse_rsn(rsn_ie([1])[2:]), False, True), "WPA2_ENTERPRISE")
        self.assertEqual(classify(None, False, True), "WEP")
        self.assertEqual(classify(None, False, False), "OPEN")

    def test_networks_and_findings_pass_validator(self):
        frames = [beacon(self.B, "casa", rsn_ie([2, 8], caps=0x80)),
                  beacon(b"\x11" * 6, "abierta"),
                  beacon(b"\x22" * 6, "vieja", privacy=True)]
        res = run(frames)
        kinds = {n["ssid"]: n["kind"] for n in res["networks"]}
        self.assertEqual(kinds, {"casa": "WPA3_TRANSITION", "abierta": "OPEN", "vieja": "WEP"})
        fnd = wifi80211_findings(res)
        ids = sorted(f.finding_id for f in fnd)
        self.assertEqual(ids, ["AP80211_OPEN", "AP80211_PMF_NOT_REQUIRED", "AP80211_WEP", "AP80211_WPA3_TRANSITION"])
        self.assertTrue(all(not check_finding(f) for f in fnd))

    def test_radiotap_and_duplicate_bssid(self):
        rt = b"\x00\x00\x08\x00\x00\x00\x00\x00"
        b = beacon(self.B, "casa", rsn_ie([8], caps=0xC0))
        res = run([rt + b, rt + b], link=127)
        self.assertEqual(len(res["networks"]), 1)
        self.assertEqual([f.finding_id for f in wifi80211_findings(res)], ["AP80211_WPA3"])

    def test_sae_frames_counted(self):
        res = run([auth(self.B, 3, 1, 0), auth(self.B, 3, 1, 76), auth(self.B, 3, 2, 0), auth(self.B, 0, 1, 0)])
        self.assertEqual(res["sae"], {"commit": 2, "anti_clogging_token_requested": 1, "confirm": 1})
        f = wifi80211_findings(res)
        self.assertEqual([x.finding_id for x in f], ["AP80211_SAE_OBSERVED"])

    def test_non_80211_capture_returns_none(self):
        self.assertIsNone(run([b"\x00" * 60], link=1))


if __name__ == "__main__":
    unittest.main()
