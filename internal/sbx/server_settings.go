package sbx

import (
	"net/http"
)

// getSandboxSettings serves the settings pages of one sandbox.
func (s *Server) getSandboxSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.backend.SandboxSettings(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

// getSandboxStats serves the resource panel of a running sandbox.
func (s *Server) getSandboxStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.backend.Stats(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stats": stats})
}

// updateSandboxSettings changes the settings of one sandbox. The body carries
// only what changed.
func (s *Server) updateSandboxSettings(w http.ResponseWriter, r *http.Request) {
	var patch SettingsPatch
	if !decode(w, r, &patch) {
		return
	}
	settings, err := s.backend.UpdateSettings(r.PathValue("id"), patch, nil)
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	message := "设置已保存：在下次启动沙箱时生效"
	if settings.Running {
		message = "设置已保存"
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings, "message": message})
}
