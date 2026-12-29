package main

import "testing"

func TestWorkspaceFlags(t *testing.T) {
	for _, key := range []string{"-e", "--id", "--env", "--environment"} {
		o, err := parseWorkspaceOptions([]string{"claude", key, "box with spaces", "--no-start", "-C", "/workspace/app", "--", "--resume", "sid"})
		if err != nil || !o.noStart || o.idOnly != (key == "--id") || o.target != "box with spaces" || o.cwd != "/workspace/app" || len(o.arguments) != 2 || o.arguments[1] != "sid" {
			t.Fatalf("%+v: %v", o, err)
		}
	}
	for _, args := range [][]string{{"shell", "a", "b"}, {"--env"}, {"--id", "a", "-e", "b"}, {"--cwd", "--env"}, {"shell", "a", "--", "--foo"}} {
		if _, e := parseWorkspaceOptions(args); e == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
