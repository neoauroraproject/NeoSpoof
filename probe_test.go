package main

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCraftRoundTrip(t *testing.T) {
	src := net.ParseIP("192.0.2.10").To4()
	dst := net.ParseIP("198.51.100.8").To4()
	real := net.ParseIP("203.0.113.4").To4()
	var token [8]byte
	copy(token[:], []byte("tokentok"))
	payload := encodePayload(kindCanary, src, real, token)
	frame := craft(src, dst, payload, 7)
	if checksum(frame[:20]) != 0 && checksum(frame[:20]) != 0xffff {
		sum := checksum(frame[:20])
		if sum != 0 {
			t.Fatalf("ip checksum residue %#x", sum)
		}
	}
	wire, raw, ok := parseFrame(frame)
	if !ok {
		t.Fatal("frame rejected")
	}
	if !wire.Equal(src) {
		t.Fatalf("wire %s", wire)
	}
	kind, intended, gotReal, gotToken, good := decodePayload(raw)
	if !good || kind != kindCanary || !intended.Equal(src) || !gotReal.Equal(real) || gotToken != token {
		t.Fatalf("payload mismatch kind=%d intended=%v real=%v", kind, intended, gotReal)
	}
}

func TestParseIPList(t *testing.T) {
	ips, bad := parseIPList("192.0.2.1\n192.0.2.1, 198.51.100.2\nnope\n# skip\n0.0.0.0")
	if len(bad) != 2 {
		t.Fatalf("bad %#v", bad)
	}
	if len(ips) != 2 || ips[0].String() != "192.0.2.1" || ips[1].String() != "198.51.100.2" {
		t.Fatalf("ips %#v", ips)
	}
}

func TestSimpleVerdict(t *testing.T) {
	canary := tally{preserved: 2, received: 2, wires: map[string]int{canaryIP: 2}}
	code, _ := simpleVerdict(map[string]*tally{canaryIP: &canary}, 2, false, "")
	if code != "passed" {
		t.Fatalf("preserved canary => %s", code)
	}

	rewritten := tally{received: 3, wires: map[string]int{"203.0.113.9": 3}}
	code, detail := simpleVerdict(map[string]*tally{canaryIP: &rewritten}, 3, true, "")
	if code != "rewritten" || detail == "" {
		t.Fatalf("rewritten => %s %s", code, detail)
	}

	real := tally{preserved: 4, received: 4, wires: map[string]int{"203.0.113.4": 4}}
	code, _ = simpleVerdict(map[string]*tally{"203.0.113.4": &real}, 4, true, "")
	if code != "blocked" {
		t.Fatalf("only real => %s", code)
	}

	code, _ = simpleVerdict(map[string]*tally{}, 0, true, "گوش دادن تمام شد")
	if code != "none" {
		t.Fatalf("empty => %s", code)
	}
}

func TestListSummaryNeedsExpected(t *testing.T) {
	hits := map[string]*tally{
		"192.0.2.10": {preserved: 2, received: 2, wires: map[string]int{"192.0.2.10": 2}},
	}
	_, verdict, _ := summarize("list", "receiver", "done", "گوش دادن تمام شد", nil, hits, 2)
	if verdict != "report" {
		t.Fatalf("partial observation reported as %s", verdict)
	}
	_, verdict, _ = summarize("list", "receiver", "done", "", []string{"192.0.2.10"}, hits, 2)
	if verdict != "passed" {
		t.Fatalf("full list => %s", verdict)
	}
	rows, verdict, detail := summarize("list", "receiver", "done", "", []string{"192.0.2.10", "192.0.2.11"}, hits, 2)
	_, _, _, missing, pending := listView([]string{"192.0.2.10", "192.0.2.11"}, hits, true)
	if verdict != "report" || len(rows) != 1 || rows[0].Status != "passed" || missing != 1 || pending != 0 || !strings.Contains(detail, "نرسید") {
		t.Fatalf("missing row %#v %s missing=%d %s", rows, verdict, missing, detail)
	}
}

func TestParseRangesAndCIDR(t *testing.T) {
	ips, bad := parseIPList("192.0.2.1-192.0.2.3\n192.0.2.8/30\n10.0.0.0/8\n192.0.2.1\nnope")
	if len(bad) != 2 {
		t.Fatalf("bad %#v", bad)
	}
	if len(ips) != 7 || ips[0].String() != "192.0.2.1" || ips[2].String() != "192.0.2.3" || ips[3].String() != "192.0.2.8" {
		t.Fatalf("ips %#v", ips)
	}
}

func TestListPace(t *testing.T) {
	sec := listSeconds(9700)
	if sec < 50 || sec > 75 {
		t.Fatalf("9700 ips would take %ds", sec)
	}
	if listSeconds(10) > 2 {
		t.Fatalf("small list took %ds", listSeconds(10))
	}
}

func TestSampleFilePace(t *testing.T) {
	path := os.Getenv("NEOSPOOF_SAMPLE")
	if path == "" {
		t.Skip()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ips, bad := parseIPList(string(raw))
	if len(bad) != 0 {
		n := len(bad)
		if n > 3 {
			n = 3
		}
		t.Fatalf("bad %d first %v", len(bad), bad[:n])
	}
	if len(ips) < 9000 || len(ips) > 12000 {
		t.Fatalf("expanded %d", len(ips))
	}
	sec := listSeconds(len(ips))
	if sec < 50 || sec > 75 {
		t.Fatalf("%d ips in %ds", len(ips), sec)
	}
}

func TestTimeoutBounds(t *testing.T) {
	p := newProbe(defaultTestTimeout)
	if err := p.start("simple", "receiver", "", nil, time.Second); err == nil {
		t.Fatal("short timeout accepted")
	}
	if err := p.start("simple", "receiver", "", nil, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	p.stop()
}
