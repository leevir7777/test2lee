package sbx

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSessionGroupConflictHTTP22(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	group, err := svc.CreateSessionGroup(sb.ID, "Initial", "#123456")
	if err != nil {
		t.Fatal(err)
	}
	action := func(kind, name string, expected *string, status int) {
		t.Helper()
		payload, _ := json.Marshal(sessionActionRequest{Action: kind, GroupID: group.ID, Name: name, ExpectedName: expected})
		req := httptest.NewRequest(http.MethodPost, "/api/sandboxes/"+sb.ID+"/sessions", bytes.NewReader(payload))
		req.SetPathValue("id", sb.ID)
		w := httptest.NewRecorder()
		(&Server{backend: svc}).sessionAction(w, req)
		if w.Code != status {
			t.Fatalf("expected %d got %d (%s)", status, w.Code, w.Body.String())
		}
		if status == http.StatusConflict {
			var resp struct{ Code string }
			if json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Code != "session_group_changed" {
				t.Fatal("missing conflict code")
			}
		}
	}
	initial, current, empty := "Initial", "Current", " "
	action("group_rename", current, &initial, 200)
	action("group_rename", "Stale write", &initial, 409)
	action("group_delete", "", &initial, 409)
	action("group_delete", "", &empty, 400)
	action("group_create", "Other", &initial, 400)
	got, err := svc.Store.getSessionGroup(sb.ID, group.ID)
	if err != nil || got.Name != current || got.Color != "#123456" {
		t.Fatal("lost update")
	}
	action("group_rename", "Legacy", nil, 200)
	action("group_delete", "", &current, 409)
	action("group_delete", "", nil, 200)
	t.Log("guarded rename and delete reject stale names with HTTP 409, original client remains compatible")
}
