package sbx

import "testing"

func TestCLIEnforcementWin10(t *testing.T) {
	for _, states := range [][]any{
		{int32(1)}, {int32(1), int32(1)}, {uint16(1), uint16(1)}, {uint32(1), int16(1), int32(1)},
	} {
		if !cliEnforcementFull(states) {
			t.Fatal("full enforcement rejected", states)
		}
	}
	for _, states := range [][]any{
		nil, {}, {nil}, {int32(1), int32(0)}, {int32(1), int32(2)}, {uint16(19), int32(1)},
		{uint32(1), uint32(25)}, {int16(1), int16(-1)}, {int32(1), "1"}, {float64(1)}, {[]int32{1}},
	} {
		if cliEnforcementFull(states) {
			t.Fatal("ambiguous enforcement accepted", states)
		}
	}
}
