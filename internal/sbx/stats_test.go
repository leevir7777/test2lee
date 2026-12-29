package sbx

import "testing"

func TestParseGuestStats(t *testing.T) {
	out := `cpu_first=cpu  100 0 20 500 10 0 0 0 0 0
cpu_second=cpu  110 0 25 580 10 0 0 0 0 0
MemTotal=8000000kB
MemAvailable=6000000kB
iface_rx_lo=1
iface_rx_eth0=1048576
iface_tx_eth0=524288
`
	st, err := parseGuestStats(out)
	if err != nil {
		t.Fatal(err)
	}
	// 95 ticks passed, 80 of them idle: 15 / 95 of the cores were busy.
	if st.CPU < 15.7 || st.CPU > 15.9 {
		t.Errorf("CPU = %.2f, want 15", st.CPU)
	}
	if st.MemUsedMB != 1953 || st.MemTotalMB != 7812 {
		t.Errorf("memory = %d / %d MB", st.MemUsedMB, st.MemTotalMB)
	}
	if st.GuestRxBytes != 1048576 || st.GuestTxBytes != 524288 {
		t.Errorf("guest traffic = %d / %d", st.GuestRxBytes, st.GuestTxBytes)
	}
}
