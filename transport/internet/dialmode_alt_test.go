package internet

import "testing"

func TestDialModeAlternatives(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 400; i++ {
		o, err := parseDialMode("oob.0||ttl.10||")
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case len(o.oob) > 0:
			seen["oob"] = true
		case len(o.ttl) > 0:
			seen["ttl"] = true
		default:
			seen["none"] = true
		}
	}
	if len(seen) != 3 {
		t.Fatalf("want all three alternatives picked, got %v", seen)
	}
	if _, err := parseDialMode("oob.0||bogus.1"); err == nil {
		t.Fatal("an invalid alternative must fail")
	}
	spoof, err := CheckDialMode("oob.0||Decoy222.auto.a.com|b.com")
	if err != nil || !spoof {
		t.Fatalf("spoof=%v err=%v", spoof, err)
	}
}

func TestDecoyNamePool(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		o, err := parseDialMode("Decoy222.auto.a.com|b.com|c.com")
		if err != nil || o.fakeSni == nil {
			t.Fatal(err)
		}
		seen["x"] = true
	}
	if _, err := parseDialMode("Decoy222.auto.a.com|bad name"); err == nil {
		t.Fatal("an invalid name in the pool must fail")
	}
}
