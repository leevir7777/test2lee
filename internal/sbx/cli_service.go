package sbx

import (
	"bytes"
	"io"
	"net/http"
)

type cliServiceStatus struct {
	Supported bool   `json:"supported"`
	State     string `json:"state"`
	Detail    string `json:"detail"`
}

func cliServiceRequestAllowed(status cliServiceStatus, action string) bool {
	return status.Supported && (action == "install" && (status.State == "absent" || status.State == "stale") ||
		action == "remove" && (status.State == "ready" || status.State == "stale"))
}

func (s *Server) cliServiceAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	service, ok := s.backend.(*Service)
	if !ok || service.launchDisabled || s.desktop == nil || s.token == "" {
		writeError(w, http.StatusForbidden, "需要当前桌面工作台")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, cliNetworkStatus())
		return
	}
	// The network service has no HTTP listener. Management is only available
	// to the authenticated workbench, with a fixed purpose and a Windows prompt.
	body, e := io.ReadAll(io.LimitReader(r.Body, 33))
	if r.Method != http.MethodPost || s.URL() == "" || r.Header.Get("Origin") != s.URL() || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		e != nil || len(body) > 32 || !bytes.Equal(bytes.TrimSpace(body), []byte("{}")) {
		writeError(w, http.StatusBadRequest, "仅支持从当前工作台管理网络服务")
		return
	}
	action := ""
	switch r.URL.Path {
	case "/api/cli-service/install":
		action = "install"
	case "/api/cli-service/remove":
		action = "remove"
	}
	if !cliServiceRequestAllowed(cliNetworkStatus(), action) {
		writeError(w, http.StatusConflict, "网络服务状态已变化，请重新检测")
		return
	}
	if err := manageCLINetworkService(r.Context(), action); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cliNetworkStatus())
}
