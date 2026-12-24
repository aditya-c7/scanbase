package shell

import "testing"

func TestParseAndComplete(t *testing.T) {
	cmd, ok := Parse("/explain abc123")
	if !ok || cmd.Name != "/explain" || len(cmd.Args) != 1 || cmd.Args[0] != "abc123" {
		t.Fatalf("parse=%#v ok=%v", cmd, ok)
	}
	if _, ok := Parse("scan"); ok {
		t.Fatal("non-slash input should not parse as a command")
	}
	got := Complete("/su")
	if len(got) < 2 {
		t.Fatalf("autocomplete=%v", got)
	}
	found := false
	for _, c := range got {
		if c == "/surface" || c == "/supply" || c == "/suppress" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected supply-chain commands, got %v", got)
	}
}
